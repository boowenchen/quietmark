// payInvoice: pay a Quietmark invoice through the Agent API `transfer`, labelled with the computed reference.

import { type RefContext, referenceString } from "./encodings.ts";

/** The slice of the official client this module needs. */
export interface TransferClient {
  transfer(
    agentId: string,
    request: { asset: string; amount: string; recipient: string; reference?: string; note?: string; confidential?: boolean },
    options?: { idempotencyKey?: string },
  ): Promise<unknown>;
}

export interface PrivateInvoice {
  asset: string;
  amount: string;
  recipient: string;
}

export interface PayInvoiceInput {
  agentId: string;
  invoice: PrivateInvoice;
  ref: RefContext;
  idempotencyKey?: string;
  note?: string;
}

/** Builds the exact `transfer` request for an invoice (no network). */
export function buildTransferRequest(input: PayInvoiceInput) {
  const { invoice, ref, note } = input;
  if (!/^[1-9][0-9]{0,37}$/.test(invoice.amount)) {
    throw new RangeError("amount must be a canonical decimal of at most 38 digits");
  }
  return {
    asset: invoice.asset,
    amount: invoice.amount,
    recipient: invoice.recipient,
    reference: referenceString(ref),
    confidential: true,
    ...(note === undefined ? {} : { note }),
  };
}

export async function payInvoice(api: TransferClient, input: PayInvoiceInput) {
  const request = buildTransferRequest(input);
  const options = input.idempotencyKey === undefined ? undefined : { idempotencyKey: input.idempotencyKey };
  const result = await api.transfer(input.agentId, request, options);
  return { request, result };
}
