// Everything that talks to the Concordium node. Kept apart so the record logic and the
// re-checker's comparisons stay testable without a network.

import {
  AccountAddress,
  CcdAmount,
  ContractAddress,
  DataBlob,
  Energy,
  Parameter,
  ReceiveName,
  SequenceNumber,
  Transaction,
  TransactionHash,
  TransactionKindString,
  TransactionStatusEnum,
  TransactionSummaryType,
  buildAccountSigner,
  parseWallet,
} from "@concordium/web-sdk";
import { ConcordiumGRPCNodeClient, credentials } from "@concordium/web-sdk/nodejs";

export const TESTNET = {
  host: "grpc.testnet.concordium.com",
  port: 20000,
  // Agent Registry (CIS-8004) on testnet, read from the live Concordium MCP server
  // (contract_info, network=testnet) on 2026-11-07.
  registry: [12802n, 0n] as const,
  explorerTx: "https://ccdexplorer.io/testnet/transaction/",
} as const;

export class ChainError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ChainError";
  }
}

export function testnetClient(timeoutMs = 20000): ConcordiumGRPCNodeClient {
  return new ConcordiumGRPCNodeClient(TESTNET.host, TESTNET.port, credentials.createSsl(), {
    timeout: timeoutMs,
  });
}

export interface RegisteredData {
  readonly txHash: string;
  readonly blockHash: string;
  readonly sender: string;
  readonly data: Uint8Array;
}

function hexToBytes(hex: string): Uint8Array {
  if (!/^([0-9a-fA-F]{2})*$/.test(hex)) throw new ChainError("registered data is not hex");
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  return out;
}

/**
 * Reads a FINALIZED register-data transaction. Anything else (unknown hash, not yet
 * finalized, another transaction type, a rejected transaction) is an error: a re-checker
 * must never treat "not found" as "fine".
 */
export async function readRegisteredData(
  client: ConcordiumGRPCNodeClient,
  txHashHex: string,
): Promise<RegisteredData> {
  if (!/^[0-9a-f]{64}$/.test(txHashHex)) throw new ChainError("transaction hash must be 64 lowercase hex chars");
  let status;
  try {
    status = await client.getBlockItemStatus(TransactionHash.fromHexString(txHashHex));
  } catch (e) {
    throw new ChainError(`node could not return transaction ${txHashHex}: ${(e as Error).message}`);
  }
  if (status.status !== TransactionStatusEnum.Finalized) {
    throw new ChainError(`transaction ${txHashHex} is ${status.status}, not finalized`);
  }
  const summary = status.outcome.summary;
  if (summary === null || summary === undefined) throw new ChainError("node returned an outcome this SDK cannot read");
  if (summary.type !== TransactionSummaryType.AccountTransaction) {
    throw new ChainError("not an account transaction");
  }
  if (summary.transactionType !== TransactionKindString.RegisterData) {
    throw new ChainError(`not a register-data transaction (${summary.transactionType})`);
  }
  return {
    txHash: txHashHex,
    blockHash: status.outcome.blockHash.toString(),
    sender: summary.sender.address,
    data: hexToBytes(summary.dataRegistered.data),
  };
}

export interface FinalizedTransfer {
  readonly txHash: string;
  readonly blockHash: string;
  readonly sender: string;
  readonly to: string;
  readonly microCcd: bigint;
  readonly memo: Uint8Array | null;
}

/** Reads a FINALIZED CCD transfer (with or without memo). Anything else is an error. */
export async function readTransfer(client: ConcordiumGRPCNodeClient, txHashHex: string): Promise<FinalizedTransfer> {
  if (!/^[0-9a-f]{64}$/.test(txHashHex)) throw new ChainError("transaction hash must be 64 lowercase hex chars");
  let status;
  try {
    status = await client.getBlockItemStatus(TransactionHash.fromHexString(txHashHex));
  } catch (e) {
    throw new ChainError(`node could not return transaction ${txHashHex}: ${(e as Error).message}`);
  }
  if (status.status !== TransactionStatusEnum.Finalized) {
    throw new ChainError(`transaction ${txHashHex} is ${status.status}, not finalized`);
  }
  const s = status.outcome.summary;
  if (s === null || s === undefined || s.type !== TransactionSummaryType.AccountTransaction) {
    throw new ChainError("not an account transaction");
  }
  if (s.transactionType === TransactionKindString.Transfer) {
    return {
      txHash: txHashHex, blockHash: status.outcome.blockHash.toString(), sender: s.sender.address,
      to: s.transfer.to.address, microCcd: s.transfer.amount.microCcdAmount, memo: null,
    };
  }
  if (s.transactionType === TransactionKindString.TransferWithMemo) {
    return {
      txHash: txHashHex, blockHash: status.outcome.blockHash.toString(), sender: s.sender.address,
      to: s.transfer.to.address, microCcd: s.transfer.amount.microCcdAmount, memo: hexToBytes(s.memo.memo),
    };
  }
  throw new ChainError(`not a CCD transfer (${s.transactionType})`);
}

/** Pays `microCcd` to `to`, with an optional memo (≤ 256 bytes); waits for finalization. */
export async function sendTransfer(
  client: ConcordiumGRPCNodeClient,
  walletExportJson: string,
  to: string,
  microCcd: bigint,
  memo: Uint8Array | null,
): Promise<{ txHash: string; blockHash: string }> {
  const wallet = parseWallet(walletExportJson);
  const sender = AccountAddress.fromBase58(wallet.value.address);
  let nonce: SequenceNumber.Type;
  try {
    nonce = (await client.getNextAccountNonce(sender)).nonce;
  } catch (e) {
    throw new ChainError(`cannot read next nonce for ${wallet.value.address}: ${(e as Error).message}`);
  }
  const payload = { amount: CcdAmount.fromMicroCcd(microCcd), toAddress: AccountAddress.fromBase58(to) };
  const signer = buildAccountSigner(wallet);
  const finalized = memo === null
    ? await Transaction.signAndFinalize(Transaction.transfer(payload).addMetadata({ sender, nonce }).build(), signer)
    : await Transaction.signAndFinalize(
        Transaction.transfer(payload, new DataBlob(Uint8Array.from(memo).buffer)).addMetadata({ sender, nonce }).build(),
        signer,
      );
  let hash: TransactionHash.Type;
  try {
    hash = await client.sendTransaction(finalized);
  } catch (e) {
    throw new ChainError(`node refused the payment: ${(e as Error).message}`);
  }
  let inBlock;
  try {
    inBlock = await client.waitForTransactionFinalization(hash);
  } catch (e) {
    throw new ChainError(`sent ${hash.toString()} but finalization not observed: ${(e as Error).message}`);
  }
  const s = inBlock.summary;
  if (s !== null && s !== undefined && s.type === TransactionSummaryType.AccountTransaction && s.transactionType === TransactionKindString.Failed) {
    throw new ChainError(`payment ${TransactionHash.toHexString(hash)} was rejected`);
  }
  return { txHash: TransactionHash.toHexString(hash), blockHash: inBlock.blockHash.toString() };
}

export async function balanceMicroCcd(client: ConcordiumGRPCNodeClient, account: string): Promise<bigint> {
  try {
    const info = await client.getAccountInfo(AccountAddress.fromBase58(account));
    return info.accountAmount.microCcdAmount;
  } catch (e) {
    throw new ChainError(`cannot read balance of ${account}: ${(e as Error).message}`);
  }
}

/** Signs a contract update (e.g. CIS-8004.register) with the wallet key, sends, waits for finalization. */
export async function sendContractUpdate(
  client: ConcordiumGRPCNodeClient,
  walletExportJson: string,
  contract: readonly [bigint, bigint],
  receiveName: string,
  parameterHex: string,
  maxEnergy: bigint,
): Promise<{ txHash: string; blockHash: string }> {
  const wallet = parseWallet(walletExportJson);
  const sender = AccountAddress.fromBase58(wallet.value.address);
  let nonce: SequenceNumber.Type;
  try {
    nonce = (await client.getNextAccountNonce(sender)).nonce;
  } catch (e) {
    throw new ChainError(`cannot read next nonce for ${wallet.value.address}: ${(e as Error).message}`);
  }
  const tx = Transaction.updateContract(
    {
      amount: CcdAmount.zero(),
      address: ContractAddress.create(contract[0], contract[1]),
      receiveName: ReceiveName.fromString(receiveName),
      message: Parameter.fromHexString(parameterHex),
    },
    Energy.create(maxEnergy),
  )
    .addMetadata({ sender, nonce })
    .build();
  const finalized = await Transaction.signAndFinalize(tx, buildAccountSigner(wallet));
  let hash: TransactionHash.Type;
  try {
    hash = await client.sendTransaction(finalized);
  } catch (e) {
    throw new ChainError(`node refused the transaction: ${(e as Error).message}`);
  }
  let inBlock;
  try {
    inBlock = await client.waitForTransactionFinalization(hash);
  } catch (e) {
    throw new ChainError(`sent ${hash.toString()} but finalization not observed: ${(e as Error).message}`);
  }
  const s = inBlock.summary;
  if (s !== null && s !== undefined && s.type === TransactionSummaryType.AccountTransaction && s.transactionType === TransactionKindString.Failed) {
    throw new ChainError(`transaction ${TransactionHash.toHexString(hash)} was rejected by the contract`);
  }
  return { txHash: TransactionHash.toHexString(hash), blockHash: inBlock.blockHash.toString() };
}

/** Signs with a key file exported from a Concordium wallet and sends; waits for finalization. */
export async function sendRegisterData(
  client: ConcordiumGRPCNodeClient,
  walletExportJson: string,
  data: Uint8Array,
): Promise<{ txHash: string; blockHash: string }> {
  const wallet = parseWallet(walletExportJson);
  const sender = AccountAddress.fromBase58(wallet.value.address);
  let nonce: SequenceNumber.Type;
  try {
    nonce = (await client.getNextAccountNonce(sender)).nonce;
  } catch (e) {
    throw new ChainError(`cannot read next nonce for ${wallet.value.address}: ${(e as Error).message}`);
  }
  const blob = new DataBlob(Uint8Array.from(data).buffer);
  const tx = Transaction.registerData({ data: blob })
    .addMetadata({ sender, nonce })
    .build();
  const finalized = await Transaction.signAndFinalize(tx, buildAccountSigner(wallet));
  let hash: TransactionHash.Type;
  try {
    hash = await client.sendTransaction(finalized);
  } catch (e) {
    throw new ChainError(`node refused the transaction: ${(e as Error).message}`);
  }
  let inBlock;
  try {
    inBlock = await client.waitForTransactionFinalization(hash);
  } catch (e) {
    throw new ChainError(`sent ${hash.toString()} but finalization not observed: ${(e as Error).message}`);
  }
  return { txHash: TransactionHash.toHexString(hash), blockHash: inBlock.blockHash.toString() };
}
