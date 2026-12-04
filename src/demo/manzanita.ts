/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

/**
 * Manzanita Outfitters: a fictional company, assembled from Reactor contributions.
 *
 * The port of the Python `personal_agent_protocol.demo.manzanita`, for tests
 * and the language pairings: a user wants to return a jacket that is not
 * warm enough. Manzanita offers Direct, Device and Mediated Sign-In, a company
 * agent, an OpenAPI API, an MCP server, web pages joined to the agent's Session
 * (§6), and the Operations extension. Its parts are contributions:
 *
 * - `ManzanitaAccounts` (`pap.company.accounts`): one account, Ada's, with a
 *   password and a one-time code.
 * - `ManzanitaAgent` (`pap.company.agent`): reads the order once signed in
 *   (`authorization` until then) and offers the exchange as an operation.
 * - `ManzanitaApi` (`pap.company.api`): orders, and consequential calls that
 *   need the user's approval (`403 approval_required`).
 * - `ManzanitaMcp` (`pap.company.mcp`): the same orders and exchange, as MCP
 *   tools (§7, Operations 4).
 * - `ExchangeExecutor` (`pap.company.operationExecutor`): performs the
 *   exchange, once. Gift wrap, a return that fails partway, and a repair whose
 *   carrier never answers show the other ends of an operation.
 * - `ManzanitaWebsite` (`pap.company.website`): the order's exchange page, whose form asks for
 *   approval in a joined browser (`Poppy-Operation`, the operations endpoint), and the in-store
 *   pickup page, whose form is a step for the User (Browser Control, marked
 *   `data-poppy-user-step`).
 *
 * Not part of either published entry: tests import it from `lib/demo/`.
 */

import { timingSafeEqual } from "node:crypto";

import type { PlatformInput } from "@datalayer/reactor";

import {
  ApiResults,
  CompanyAccounts,
  CompanyAgents,
  CompanyApis,
  CompanyConfig,
  CompanyMcps,
  CompanyStores,
  CompanyWebsites,
  OperationExecutors,
  OperationFailed,
  OperationOutcomeUnknown,
  ToolResults,
  WebResults,
  buildCompany,
  type AccountDirectory,
  type ActionResult,
  type CompanyConfigOptions,
  type ApiCall,
  type ApiResult,
  type Authenticated,
  type CompanyAgent,
  type CompanyApi,
  type CompanyMcp,
  type CompanyService,
  type CompanyStore,
  type Decline,
  type DeclineRequest,
  type OperationExecutor,
  type ProposedOperation,
  type Reply,
  type SignInContext,
  type ToolResult,
  type Turn,
  type CompanyWebsite,
  type WebCall,
  type WebResult,
} from "../company/index.js";
import type { Link, Operation } from "../models.js";
import { Clocks, type Clock, type PapCoreOptions } from "../reactor.js";
import type { SecretValue } from "../secret.js";

export const DOMAIN = "manzanita.example";
/** Manzanita's logo, a square image (§3.1; guides, *Adopting the protocol*). */
export const LOGO_URI = `https://${DOMAIN}/logo.png`;
/** The terms of service for talking with its agent, and for its API (§3.1, from 1.1). */
export const AGENT_TERMS = `https://${DOMAIN}/legal/agent-terms`;
export const API_TERMS = `https://${DOMAIN}/legal/api-terms`;
export const ADA = { email: "ada@example.com", password: "correct horse battery staple" } as const;
export const ADA_CODE = "246810";
/** The page an order reply refers to, sent as a link to an agent that lists Links (Links 3). */
export const TRACKING_LINK: Link = {
  url: `https://${DOMAIN}/orders/ord_7Hk2/tracking`,
  title: "Tracking for order ord_7Hk2",
};
/**
 * The notice an exchange reply carries, as a disclosure to an agent that lists Disclosures,
 * in `text` to any other (Disclosures 2, 3).
 */
export const EXCHANGE_NOTICE = "Exchanged items ship once the original jacket is received.";
/** The `reason` of the `user_requested` event Manzanita adds for a damaged jacket (§8.10). */
export const INVITATION = "A returns specialist would like to talk with you about the damaged jacket.";
/** Manzanita's first message in the Direct Conversation the user accepted (§8.10). */
export const OPENING = "Hi, this is Rosa from Manzanita returns. Tell me what happened with the jacket.";
/**
 * Replies that say only yes (guides, *Explicit replies and approvals*): one could answer sign-in,
 * an earlier question or a request for approval, so a company agent treats it as answering none
 * of them and asks which is meant, acting on nothing.
 */
export const ACKNOWLEDGEMENTS: ReadonlySet<string> = new Set([
  "yes", "ok", "okay", "done", "sure", "fine", "go ahead", "approved", "confirmed", "agreed",
]);
/** What the demo company agent answers such a reply with. */
export const WHICH_ONE = "Which do you mean? Say what you are answering, and I will go on from there.";

/** Whether `text` is a bare acknowledgement, which could answer more than one question. */
export function acknowledgementOnly(text: string | undefined): boolean {
  return ACKNOWLEDGEMENTS.has((text ?? "").trim().replace(/[.!]+$/u, "").toLowerCase());
}

export const ORDER = {
  order_id: "ord_7Hk2",
  item: "Ridge Jacket, size M",
  status: "delivered",
} as const;

/** The jackets Manzanita's UCP catalog search answers from. */
export const UCP_PRODUCTS = [
  { id: "stormline-insulated-m", title: "Stormline insulated jacket, M", price: { amount: 12900, currency: "USD" } },
  { id: "stormline-insulated-l", title: "Stormline insulated jacket, L", price: { amount: 12900, currency: "USD" } },
  { id: "trailhead-shell-m", title: "Trailhead shell jacket, M", price: { amount: 8900, currency: "USD" } },
] as const;

/**
 * Manzanita's own rule (Operations 6): a return is refunded only on the person's own approval.
 * An approval a personal agent gave on an instruction is declined, with a way on; the same
 * revision approved by the person is acted on.
 */
export function declineAgentReturns(request: DeclineRequest): Decline | undefined {
  if (request.action === "orders.return" && request.approval.approver === "agent") {
    return {
      reason: "A return is refunded only when you approve it yourself.",
      alternative: {
        instructions: "Approve the return when your personal agent asks you.",
        references: [{ type: "web", url: "https://manzanita.example/returns" }],
      },
    };
  }
  return undefined;
}

export const CONFIG_OPTIONS: CompanyConfigOptions = {
  name: "Manzanita Outfitters",
  domain: DOMAIN,
  scopes: ["orders:read", "orders:write"],
  agentDescription: "Anything about your orders, returns, and our outdoor gear",
  writeScopes: ["orders:write"],
  links: true,
  disclosures: true,
  mediatedFields: [
    ["email", "Email", false],
    ["password", "Password", true],
  ],
  scopeDescriptions: {
    "orders:read": "See your orders, returns and exchanges",
    "orders:write": "Exchange or return items in your orders",
  },
  scopeHints: { "orders:read": ["none", true], "orders:write": ["reversible", true] },
  excludedTasks: [{ task: "Change the size of an item after it has shipped" }],
  decline: declineAgentReturns,
  // The gaps Manzanita already knows about, reported by ID from 1.1 (§9.3).
  feedbackTasks: [
    { id: "installments", task: "Pay in installments" },
    { id: "split-payment", task: "Split a payment across two cards" },
  ],
  // Its logo (§3.1, which 1.1 recommends) and the terms of its agent and its API (§3.1, from
  // 1.1): the API's are the URL its OpenAPI description gives too.
  logoUri: LOGO_URI,
  tosUris: { agent: AGENT_TERMS, openapi: API_TERMS },
  feedbackAnswers: {
    "Pay with a gift card": {
      instructions: "Gift cards are applied on the checkout page, before paying.",
      references: [{ type: "web", url: "https://manzanita.example/checkout" }],
    },
  },
  web: true,
  // Operations on the website: the exchange page asks for approval in a joined browser.
  websiteOperations: true,
  // Browser Control, version 1: the pickup page marks its form as the User's step.
  browserControl: true,
  // The UCP test shop (the UCP extension, version 1): its catalog, searched through UCP.
  ucp: true,
  ucpProducts: UCP_PRODUCTS,
};
export const CONFIG = new CompanyConfig(CONFIG_OPTIONS);

function same(value: string, expected: string): boolean {
  const a = Buffer.from(value);
  const b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}

/** Ada's account: her password, then a code sent to her email. */
export class ManzanitaAccounts implements AccountDirectory {
  async authenticate(
    credentials: Readonly<Record<string, SecretValue>>,
    _context: SignInContext,
  ): Promise<Authenticated | undefined> {
    const email = credentials.email;
    const password = credentials.password;
    if (
      email === undefined ||
      password === undefined ||
      email.reveal() !== ADA.email ||
      !same(password.reveal(), ADA.password)
    ) {
      return undefined;
    }
    return { accountId: "acct_ada", codeReference: "code_ada", sentTo: "a•••@example.com" };
  }

  async checkCode(codeReference: string, code: SecretValue): Promise<boolean> {
    return codeReference === "code_ada" && same(code.reveal(), ADA_CODE);
  }
}

export const EXCHANGE: ProposedOperation = {
  action: "orders.exchange",
  summary:
    "Exchange the Ridge Jacket (M) from order ord_7Hk2 for the " +
    "insulated Ridge Jacket (M), USD 70.00 more.",
  terms: {
    order_id: "ord_7Hk2",
    price_difference: { amount: "70.00", currency: "USD" },
  },
  subject: "ord_7Hk2",
};

/** What each consequential API path needs the user's approval of (Operations 4). */
export const PROPOSALS: Readonly<Record<string, ProposedOperation>> = {
  exchanges: EXCHANGE,
  "gift-wrap": {
    action: "orders.gift_wrap",
    summary: "Gift-wrap order ord_7Hk2 before it ships again, USD 5.00.",
    terms: { order_id: "ord_7Hk2", price: { amount: "5.00", currency: "USD" } },
    subject: "ord_7Hk2",
  },
  returns: {
    action: "orders.return",
    summary: "Return the Ridge Jacket (M) from order ord_7Hk2 for a refund of USD 180.00.",
    terms: { order_id: "ord_7Hk2", refund: { amount: "180.00", currency: "USD" } },
    subject: "ord_7Hk2",
  },
  repairs: {
    action: "orders.repair",
    summary: "Send the Ridge Jacket (M) from order ord_7Hk2 for a zip repair, free.",
    terms: { order_id: "ord_7Hk2", price: { amount: "0.00", currency: "USD" } },
    subject: "ord_7Hk2",
  },
};

/** Manzanita's company agent: a few rules, enough to show the protocol. */
export class ManzanitaAgent implements CompanyAgent {
  async respond(turn: Turn): Promise<readonly Reply[]> {
    const text = (turn.text ?? "").toLowerCase();
    if (turn.opening) {
      // The user accepted the invitation: the company speaks first (§8.10).
      return [{ text: OPENING, persona: { id: "rosa", name: "Rosa" } }];
    }
    if (acknowledgementOnly(turn.text)) {
      // A reply that could answer more than one open question answers none (guides).
      return [{ text: WHICH_ONE }];
    }
    if (turn.accountId !== undefined && text.includes("damaged")) {
      // A person would like to talk with the user: an invitation, not a message.
      return [{ text: "I'm sorry about that. A returns specialist would like a word." }, { userRequested: INVITATION }];
    }
    if (turn.accountId === undefined) {
      if (text.includes("order") || text.includes("jacket") || text.includes("exchange")) {
        return [
          { text: "I can look that up once you sign in to your Manzanita account." },
          { authorization: ["insufficient_scope", "orders:read orders:write"] },
        ];
      }
      return [{ text: "Hello from Manzanita Outfitters. Ask me about an order." }];
    }
    if (text.includes("exchange") || text.includes("warmer")) {
      if (!turn.scopes.includes("orders:write")) {
        return [{ authorization: ["insufficient_scope", "orders:write"] }];
      }
      if (!turn.supportsOperations) {
        // No operation can reach this agent: say so, never "here is the exchange".
        return [
          {
            text:
              "The insulated Ridge Jacket is in stock. Your agent cannot approve exchanges " +
              "with us: exchange it on manzanita.example.",
          },
        ];
      }
      return [
        {
          text: "The insulated Ridge Jacket is in stock. Here is the exchange.",
          operation: EXCHANGE,
          disclosures: [EXCHANGE_NOTICE],
        },
      ];
    }
    if (!turn.scopes.includes("orders:read")) {
      // Signed in, but not allowed to read orders: ask for the scope, say nothing.
      return [{ authorization: ["insufficient_scope", "orders:read"] }];
    }
    return [{ text: "Your order ord_7Hk2: Ridge Jacket, size M, delivered.", data: { ...ORDER }, links: [TRACKING_LINK] }];
  }
}

/** Manzanita's OpenAPI API: orders, and exchanges that need the user's approval. */
export class ManzanitaApi implements CompanyApi {
  readonly description = "Orders and exchanges";

  openapi(): Record<string, unknown> {
    return {
      openapi: "3.1.0",
      info: { title: "Manzanita Outfitters", version: "1", termsOfService: API_TERMS },
      paths: {
        "/api/orders": { get: { summary: "Your orders (orders:read)" } },
        "/api/orders/{order_id}/exchanges": {
          post: { summary: "An exchange (orders:write): 403 approval_required" },
        },
        "/api/orders/{order_id}/gift-wrap": {
          post: { summary: "Gift wrap (orders:write): 403 approval_required" },
        },
        "/api/orders/{order_id}/returns": {
          post: { summary: "A return (orders:write): 403 approval_required" },
        },
        "/api/orders/{order_id}/repairs": {
          post: { summary: "A repair (orders:write): 403 approval_required" },
        },
      },
    };
  }

  async handle(call: ApiCall): Promise<ApiResult> {
    if (call.method === "GET" && call.path === "/orders") {
      if (call.accountId === undefined) return ApiResults.insufficientScope("orders:read");
      if (!call.scopes.includes("orders:read")) return ApiResults.insufficientScope("orders:read");
      return { body: { orders: [{ ...ORDER }] } };
    }
    const prefix = `/orders/${ORDER.order_id}/`;
    if (call.method === "POST" && call.path.startsWith(prefix)) {
      const proposal = PROPOSALS[call.path.slice(prefix.length)];
      if (proposal === undefined) return ApiResults.notFound();
      if (call.accountId === undefined) return ApiResults.insufficientScope("orders:write");
      if (!call.scopes.includes("orders:write")) {
        return ApiResults.insufficientScope("orders:write");
      }
      return { operation: proposal };
    }
    return ApiResults.notFound();
  }
}

/** Manzanita's MCP server: the same orders and exchange, as tools (§7, Operations 4). */
export class ManzanitaMcp implements CompanyMcp {
  readonly description = "Orders and exchanges, as MCP tools";

  tools(): Record<string, unknown>[] {
    return [
      {
        name: "list_orders",
        description: "Your orders (orders:read).",
        inputSchema: { type: "object", properties: {} },
      },
      {
        name: "exchange_jacket",
        description: "Exchange for the insulated jacket (orders:write).",
        inputSchema: { type: "object", properties: {} },
      },
    ];
  }

  async call(name: string, _args: Readonly<Record<string, unknown>>, call: ApiCall): Promise<ToolResult> {
    if (name === "list_orders") {
      if (call.accountId === undefined) return ToolResults.insufficientScope("orders:read");
      if (!call.scopes.includes("orders:read")) return ToolResults.insufficientScope("orders:read");
      return {
        text: "Order ord_7Hk2: Ridge Jacket, size M, delivered.",
        structured: { orders: [{ ...ORDER }] },
      };
    }
    if (name === "exchange_jacket") {
      if (call.accountId === undefined) return ToolResults.insufficientScope("orders:write");
      if (!call.scopes.includes("orders:write")) return ToolResults.insufficientScope("orders:write");
      return { operation: EXCHANGE };
    }
    return { text: `Unknown tool ${name}.`, isError: true };
  }
}

/** Perform an exchange once: the operation ID is the downstream idempotency key. */
export class ExchangeExecutor implements OperationExecutor {
  readonly action = "orders.exchange";
  readonly performed: string[] = [];

  async perform(operation: Operation, _accountId: string | undefined): Promise<ActionResult> {
    this.performed.push(operation.operation_id);
    const terms = operation.terms as Record<string, unknown>;
    const difference = (terms.price_difference ?? {}) as Record<string, unknown>;
    const amount = `${String(difference.currency ?? "USD")} ${String(difference.amount ?? "0.00")}`;
    return {
      summary:
        "Exchanged the Ridge Jacket (M) for the insulated Ridge Jacket (M). " +
        `${amount} charged to the card ending 4242; a return label was emailed.`,
      data: { order_id: terms.order_id, charged: difference },
    };
  }
}

export class GiftWrapExecutor implements OperationExecutor {
  readonly action = "orders.gift_wrap";
  readonly performed: string[] = [];

  async perform(operation: Operation, _accountId: string | undefined): Promise<ActionResult> {
    this.performed.push(operation.operation_id);
    return {
      summary: "Order ord_7Hk2 will be gift-wrapped. USD 5.00 charged to the card ending 4242.",
    };
  }
}

/** A return that fails partway: the label exists, the refund did not go through. */
export class ReturnExecutor implements OperationExecutor {
  readonly action = "orders.return";
  readonly performed: string[] = [];

  async perform(operation: Operation, _accountId: string | undefined): Promise<ActionResult> {
    this.performed.push(operation.operation_id);
    throw new OperationFailed({
      summary:
        "A return label for the Ridge Jacket (M) was emailed, but the refund of " +
        "USD 180.00 could not be issued; no money moved.",
      data: { return_label: "rtn_8Lp3", refunded: null },
    });
  }
}

/** A repair booked with a carrier that never answers: the outcome is unknown. */
export class RepairExecutor implements OperationExecutor {
  readonly action = "orders.repair";
  readonly performed: string[] = [];

  async perform(operation: Operation, _accountId: string | undefined): Promise<ActionResult> {
    this.performed.push(operation.operation_id);
    throw new OperationOutcomeUnknown("the carrier did not answer");
  }
}

/** The order's pages on Manzanita's website. */
export const EXCHANGE_PAGE = `/orders/${ORDER.order_id}/exchange`;
export const PICKUP_PAGE = `/orders/${ORDER.order_id}/pickup`;
/** The stores the pickup page offers. */
export const STORES = ["Portland", "Bend", "Eugene"] as const;

function sitePage(title: string, body: string): string {
  return `<!doctype html><meta charset=utf-8><title>${title}</title>${body}`;
}

/**
 * Manzanita's website: the order's exchange page and its in-store pickup page.
 *
 * The exchange form asks for approval: a joined browser whose join declared Operations
 * version 3 gets a reference (`Poppy-Operation`) and, once the approval is recorded at the
 * operations endpoint, the same form performs the exchange once (Operations 4, 6). Any other
 * browser is sent to sign in to the website, its own flow.
 *
 * The pickup form is the User's step (Browser Control 4): marked `submission`, with the last
 * digits of the User's ID marked `interaction`. The page sends `navigator.poppy.controller`
 * with the form, and the website records it with the pickup, as what the agent's software
 * said, never as proof (Browser Control 8).
 */
export class ManzanitaWebsite implements CompanyWebsite {
  /** Each pickup arranged: the store, and the `controller` value the page sent. */
  readonly pickups: { store: string; controller: string }[] = [];

  async handle(call: WebCall): Promise<WebResult> {
    if (call.method === "GET" && call.path === "/") {
      return {
        body: sitePage(
          "Manzanita Outfitters",
          `<p><a href="${EXCHANGE_PAGE}">Exchange your Ridge Jacket</a></p>` +
            `<p><a href="${PICKUP_PAGE}">Pick up your order in a store</a></p>`,
        ),
      };
    }
    if (call.path === EXCHANGE_PAGE) return ManzanitaWebsite.#exchange(call);
    if (call.path === PICKUP_PAGE) return this.#pickup(call);
    return WebResults.notFound();
  }

  static #exchange(call: WebCall): WebResult {
    if (call.method === "GET") {
      return {
        body: sitePage(
          "Exchange",
          "<p>Exchange the Ridge Jacket (M) for the insulated Ridge Jacket (M), USD 70.00 more.</p>" +
            `<form method="post" action="${EXCHANGE_PAGE}">` +
            '<input type="hidden" name="replacement" value="ridge-insulated-m">' +
            "<button>Exchange</button></form>",
        ),
      };
    }
    if (call.form.replacement !== "ridge-insulated-m") {
      return { status: 400, body: sitePage("Exchange", "<p>Choose a replacement.</p>") };
    }
    if (call.accountId === undefined || !call.scopes.includes("orders:write")) {
      return { status: 401, body: sitePage("Sign in", "<p>Sign in to Manzanita to exchange an item.</p>") };
    }
    return {
      operation: EXCHANGE,
      ownApproval: sitePage("Confirm", "<p>Confirm the exchange on manzanita.example, signed in.</p>"),
    };
  }

  #pickup(call: WebCall): WebResult {
    if (call.method === "GET") {
      const options = STORES.map((store) => `<option>${store}</option>`).join("");
      return {
        body: sitePage(
          "Pick up in store",
          `<form method="post" action="${PICKUP_PAGE}" id="pickup"` +
            ' data-poppy-user-step="submission">' +
            `<label>Store <select name="store">${options}</select></label>` +
            "<label>Last four digits of your ID " +
            '<input name="id_last4" data-poppy-user-step="interaction"></label>' +
            '<input type="hidden" name="controller" value="">' +
            "<button>Arrange pickup</button></form>" +
            "<script>document.getElementById('pickup').addEventListener('submit'," +
            " (event) => { event.target.elements.controller.value =" +
            " navigator.poppy?.controller ?? ''; });</script>",
        ),
      };
    }
    const store = call.form.store ?? "";
    const last4 = call.form.id_last4 ?? "";
    if (!(STORES as readonly string[]).includes(store) || !/^[0-9]{4}$/.test(last4)) {
      return { status: 400, body: sitePage("Pick up in store", "<p>Choose a store and your ID.</p>") };
    }
    const controller = call.form.controller ?? "";
    this.pickups.push({ store, controller });
    return {
      body: sitePage(
        "Pickup arranged",
        `<p>Your order will be ready in ${store} tomorrow.</p>` +
          `<p>Recorded: ${controller || "no controller"}.</p>`,
      ),
    };
  }
}

/** Manzanita's contributions, and the executors a test inspects. */
export class ManzanitaPlugin {
  readonly accounts = new ManzanitaAccounts();
  readonly executor = new ExchangeExecutor();
  readonly giftWrap = new GiftWrapExecutor();
  readonly returns = new ReturnExecutor();
  readonly repairs = new RepairExecutor();
  readonly website = new ManzanitaWebsite();

  plugin(): PlatformInput {
    return {
      name: "manzanita",
      version: "1",
      contributes: [
        { point: CompanyAccounts, value: this.accounts, options: { id: "accounts" } },
        { point: CompanyAgents, value: new ManzanitaAgent(), options: { id: "agent" } },
        { point: OperationExecutors, value: this.executor, options: { id: "exchange" } },
        { point: OperationExecutors, value: this.giftWrap, options: { id: "gift-wrap" } },
        { point: OperationExecutors, value: this.returns, options: { id: "returns" } },
        { point: OperationExecutors, value: this.repairs, options: { id: "repairs" } },
        { point: CompanyApis, value: new ManzanitaApi(), options: { id: "api" } },
        { point: CompanyMcps, value: new ManzanitaMcp(), options: { id: "mcp" } },
        { point: CompanyWebsites, value: this.website, options: { id: "website" } },
      ],
    } as PlatformInput;
  }
}

export interface ManzanitaOptions extends PapCoreOptions {
  /** One clock for every party, so a test can skip a polling interval. */
  readonly clock?: Clock;
  /** Changes to Manzanita's configuration, e.g. hosted sign-in pages. */
  readonly config?: Partial<CompanyConfigOptions>;
  /**
   * Where Manzanita keeps its state: building it again over the same store is
   * Manzanita restarted (or another replica of it).
   */
  readonly store?: CompanyStore;
  /** More plugins, after Manzanita's own: a test's replacement policy or store. */
  readonly plugins?: readonly PlatformInput[];
}

/** Build Manzanita; serve it with `companyRequestListener` at `manzanita.example`. */
export function manzanita(
  options: ManzanitaOptions = {},
): { readonly service: CompanyService; readonly plugin: ManzanitaPlugin } {
  const { clock, config, store, plugins: extra = [], ...core } = options;
  const plugin = new ManzanitaPlugin();
  const plugins: PlatformInput[] = [plugin.plugin(), ...extra];
  if (store !== undefined) {
    plugins.push({
      name: "manzanita-store",
      version: "1",
      contributes: [{ point: CompanyStores, value: store, options: { id: "given-store", order: 0 } }],
    } as PlatformInput);
  }
  if (clock !== undefined) {
    plugins.push({
      name: "manzanita-clock",
      version: "1",
      contributes: [{ point: Clocks, value: clock, options: { id: "demo-clock" } }],
    } as PlatformInput);
  }
  const service = buildCompany(
    config === undefined ? CONFIG : new CompanyConfig({ ...CONFIG_OPTIONS, ...config }),
    { ...core, plugins },
  );
  return { service, plugin };
}
