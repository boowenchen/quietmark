import type { VerifiedWitnessHead } from "./crypto.ts";

export interface SignedWitnessEvidence {
  readonly nonce: string;
  readonly witnessSig: string;
}

export interface ObservedHeadRecord {
  readonly size: number;
  readonly root: string;
  readonly signed: boolean;
  readonly nonce: string | null;
  readonly witnessSig: string | null;
  readonly observedAt: string;
}

export interface EquivocationProof {
  readonly size: number;
  readonly rootA: string;
  readonly nonceA: string;
  readonly sigA: string;
  readonly rootB: string;
  readonly nonceB: string;
  readonly sigB: string;
  readonly detectedAt: string;
}

export interface RootConflictAlert {
  readonly size: number;
  readonly baselineRoot: string;
  readonly witnessRoot: string;
  readonly witnessNonce: string;
  readonly witnessSig: string;
  readonly detectedAt: string;
  readonly detail: string;
}

export type EquivocationObservation =
  | { readonly kind: "ok" }
  | { readonly kind: "actionable_proof"; readonly proof: EquivocationProof }
  | { readonly kind: "root_only_conflict"; readonly alert: RootConflictAlert };

/**
 * Tracks witness-signed heads by size and detects witness equivocation
 * (two valid witness-signed distinct roots at the same tree size).
 *
 * QM-RT-01 fix: NEVER fabricates all-zero placeholder signatures for on-chain
 * root-only baselines. Only pairs of authentically signed heads are emitted as
 * actionable on-chain `reportEquivocation` proofs; conflicts against unsigned
 * baselines raise a critical `root_only_conflict` alert and halt relaying.
 */
export class EquivocationMonitor {
  private readonly seenBySize = new Map<number, ObservedHeadRecord>();
  private readonly alerts: EquivocationProof[] = [];
  private readonly rootConflicts: RootConflictAlert[] = [];

  /** Registers an authentically witness-verified head. */
  observe(head: VerifiedWitnessHead, observedAt = new Date().toISOString()): EquivocationObservation {
    const existing = this.seenBySize.get(head.size);
    const rootLower = head.root.toLowerCase();

    if (!existing) {
      this.seenBySize.set(head.size, {
        size: head.size,
        root: rootLower,
        signed: true,
        nonce: head.nonce.toLowerCase(),
        witnessSig: head.witnessSig.toLowerCase(),
        observedAt,
      });
      return { kind: "ok" };
    }

    if (existing.root === rootLower) {
      // Upgrade root-only baseline to cryptographically signed once witness confirms it
      if (!existing.signed) {
        this.seenBySize.set(head.size, {
          size: head.size,
          root: rootLower,
          signed: true,
          nonce: head.nonce.toLowerCase(),
          witnessSig: head.witnessSig.toLowerCase(),
          observedAt,
        });
      }
      return { kind: "ok" };
    }

    // Conflicting root at the same size!
    if (existing.signed && existing.nonce && existing.witnessSig) {
      const proof: EquivocationProof = {
        size: head.size,
        rootA: existing.root,
        nonceA: existing.nonce,
        sigA: existing.witnessSig,
        rootB: rootLower,
        nonceB: head.nonce.toLowerCase(),
        sigB: head.witnessSig.toLowerCase(),
        detectedAt: observedAt,
      };
      this.alerts.push(proof);
      return { kind: "actionable_proof", proof };
    }

    // Existing record was a read-only on-chain baseline with no stored witness signature.
    // Do NOT fabricate a zero-sig tx (which would revert InvalidSignature on chain).
    // Record a critical alert and store this signed head so a second conflicting signed head
    // becomes immediately provable on chain.
    const alert: RootConflictAlert = {
      size: head.size,
      baselineRoot: existing.root,
      witnessRoot: rootLower,
      witnessNonce: head.nonce.toLowerCase(),
      witnessSig: head.witnessSig.toLowerCase(),
      detectedAt: observedAt,
      detail: `Live witness signed conflicting root ${rootLower.slice(0, 12)} against unsigned on-chain baseline ${existing.root.slice(0, 12)} at size ${head.size}; halting relay (awaiting second signed witness for on-chain freeze)`,
    };
    this.rootConflicts.push(alert);
    this.seenBySize.set(head.size, {
      size: head.size,
      root: rootLower,
      signed: true,
      nonce: head.nonce.toLowerCase(),
      witnessSig: head.witnessSig.toLowerCase(),
      observedAt,
    });
    return { kind: "root_only_conflict", alert };
  }

  /**
   * Seeds an on-chain head into the monitor.
   * When `signedEvidence` is provided, the head is immediately eligible as proof side A
   * for on-chain `reportEquivocation`. Otherwise it is stored strictly as a read-only
   * unsigned baseline (never with zero-filled dummy signatures).
   */
  seedTrustedHead(size: number, root: string, signedEvidence?: SignedWitnessEvidence): void {
    const cleanRoot = root.replace(/^0x/i, "").toLowerCase();
    const existing = this.seenBySize.get(size);

    if (signedEvidence) {
      const cleanNonce = signedEvidence.nonce.replace(/^0x/i, "").toLowerCase();
      const cleanSig = signedEvidence.witnessSig.replace(/^0x/i, "").toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(cleanNonce) || !/^[0-9a-f]{128}$/.test(cleanSig) || /^0+$/.test(cleanSig)) {
        throw new Error("seedTrustedHead signedEvidence requires authentic non-zero nonce and 64-byte witnessSig");
      }
      if (!existing || (!existing.signed && existing.root === cleanRoot)) {
        this.seenBySize.set(size, {
          size,
          root: cleanRoot,
          signed: true,
          nonce: cleanNonce,
          witnessSig: cleanSig,
          observedAt: new Date().toISOString(),
        });
      }
      return;
    }

    if (!existing) {
      this.seenBySize.set(size, {
        size,
        root: cleanRoot,
        signed: false,
        nonce: null,
        witnessSig: null,
        observedAt: new Date().toISOString(),
      });
    }
  }

  getAlerts(): readonly EquivocationProof[] {
    return this.alerts;
  }

  getRootConflicts(): readonly RootConflictAlert[] {
    return this.rootConflicts;
  }

  hasEquivocation(): boolean {
    return this.alerts.length > 0 || this.rootConflicts.length > 0;
  }

  observedCount(): number {
    return this.seenBySize.size;
  }
}
