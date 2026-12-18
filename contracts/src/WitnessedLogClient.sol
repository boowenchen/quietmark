// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IWitnessedLogClient} from "./IWitnessedLogClient.sol";
import {Ed25519} from "./lib/Ed25519.sol";
import {RFC6962} from "./lib/RFC6962.sol";
import {WitnessPayload} from "./lib/WitnessPayload.sol";

/// @title WitnessedLogClient (C1)
/// @notice Light client of a C2SP/RFC 6962 transparency log whose heads are signed by a checkpoint witness
///         (Ed25519). A head is accepted only with a valid witness signature over the message rebuilt here
///         byte for byte from (nonce, size, root), and, when it grows the tree, an RFC 6962 consistency proof
///         from the latest accepted head. Two witness-signed different roots for one size freeze the client
///         permanently. There is no owner and nothing can be changed after deployment.
/// @dev The nonce in a witness response gives no freshness on chain; it is only part of the signed bytes.
contract WitnessedLogClient is IWitnessedLogClient {
    struct Head {
        uint64 size;
        uint64 acceptedAt;
        bytes32 root;
    }

    /// Ed25519 public key of the witness (RFC 8032 encoding)
    bytes32 public immutable WITNESS_KEY;
    uint256 private immutable WITNESS_WX;
    uint256 private immutable WITNESS_WY;
    bytes32 private immutable ORIGIN_0;
    bytes32 private immutable ORIGIN_1;
    uint256 private immutable ORIGIN_LENGTH;

    Head[] private _heads;
    bool public frozen;

    // events and errors: IWitnessedLogClient

    /// @param origin_      log origin line, for example "api.agentsonintents.com/log"
    /// @param witnessKey   witness Ed25519 public key; must be canonical and in the prime-order subgroup
    /// @param initialSize  size of the initial checkpoint, verified off-chain before deployment
    /// @param initialRoot  root of the initial checkpoint (the empty-tree root when initialSize is 0)
    constructor(string memory origin_, bytes32 witnessKey, uint64 initialSize, bytes32 initialRoot) {
        bytes memory o = bytes(origin_);
        if (!WitnessPayload.isValidOrigin(o)) revert InvalidOrigin();
        (bool ok, uint256 wx, uint256 wy) = Ed25519.decodePublicKey(witnessKey);
        if (!ok) revert InvalidWitnessKey();
        if (initialSize == 0 && initialRoot != RFC6962.EMPTY_ROOT) revert InvalidInitialHead();
        bytes32 o0;
        bytes32 o1;
        assembly ("memory-safe") {
            o0 := mload(add(o, 0x20))
            o1 := mload(add(o, 0x40))
        }
        uint256 len = o.length;
        // clear bytes past the end of the origin
        if (len < 32) {
            o0 &= bytes32(type(uint256).max << (8 * (32 - len)));
            o1 = 0;
        } else if (len < 64) {
            o1 &= bytes32(type(uint256).max << (8 * (64 - len)));
        }
        ORIGIN_0 = o0;
        ORIGIN_1 = o1;
        ORIGIN_LENGTH = len;
        WITNESS_KEY = witnessKey;
        WITNESS_WX = wx;
        WITNESS_WY = wy;
        // casting to 'uint64' is safe because block timestamps stay below 2^64 for billions of years
        // forge-lint: disable-next-line(unsafe-typecast)
        _heads.push(Head({size: initialSize, acceptedAt: uint64(block.timestamp), root: initialRoot}));
        emit HeadAccepted(0, initialSize, initialRoot, bytes32(0));
    }

    // ------------------------------------------------------------------ heads

    /// @notice Accept a witness-signed head. Permissionless.
    /// @param size             tree size in the signed checkpoint
    /// @param root             tree root in the signed checkpoint
    /// @param nonce            nonce of the witness response
    /// @param witnessSig       64-byte Ed25519 signature R || S
    /// @param consistencyProof RFC 6962 consistency proof from the latest head to (size, root)
    /// @return index of the head that now holds (size, root)
    function submitHead(
        uint64 size,
        bytes32 root,
        bytes32 nonce,
        bytes calldata witnessSig,
        bytes32[] calldata consistencyProof
    ) external returns (uint256 index) {
        if (frozen) revert Frozen();
        index = _heads.length - 1;
        Head memory latest = _heads[index];
        if (size < latest.size) revert StaleHead(size, latest.size);
        if (!_witnessSigned(size, root, nonce, witnessSig)) revert InvalidSignature();
        if (size == latest.size) {
            if (root != latest.root) revert RootMismatch();
            if (consistencyProof.length != 0) revert InvalidConsistencyProof();
            return index; // already known
        }
        if (latest.size == 0) {
            // the empty tree is a prefix of every tree; its proof is empty
            if (consistencyProof.length != 0) revert InvalidConsistencyProof();
        } else if (!RFC6962.verifyConsistency(latest.size, size, latest.root, root, consistencyProof)) {
            revert InvalidConsistencyProof();
        }
        // casting to 'uint64' is safe because block timestamps stay below 2^64 for billions of years
        // forge-lint: disable-next-line(unsafe-typecast)
        _heads.push(Head({size: size, acceptedAt: uint64(block.timestamp), root: root}));
        index++;
        emit HeadAccepted(index, size, root, nonce);
    }

    /// @notice Freeze the client with two witness-signed checkpoints that give different roots for one size.
    ///         Permissionless; frozen is permanent.
    function reportEquivocation(
        uint64 size,
        bytes32 rootA,
        bytes32 nonceA,
        bytes calldata sigA,
        bytes32 rootB,
        bytes32 nonceB,
        bytes calldata sigB
    ) external {
        if (frozen) revert Frozen();
        if (rootA == rootB) revert SameRoot();
        if (!_witnessSigned(size, rootA, nonceA, sigA)) revert InvalidSignature();
        if (!_witnessSigned(size, rootB, nonceB, sigB)) revert InvalidSignature();
        frozen = true;
        emit Equivocation(size, rootA, rootB, msg.sender);
    }

    // ------------------------------------------------------------------ views

    /// @notice Inclusion of `entry` (leaf = SHA-256(0x00 || entry)) at `leafIndex` in head `headIndex`.
    ///         Exact path length, leafIndex < size. Returns false for an unknown head index.
    ///         Does not look at `frozen`; callers decide what a frozen client means for them.
    function verifyInclusion(uint256 headIndex, uint256 leafIndex, bytes32 entry, bytes32[] calldata path)
        external
        view
        returns (bool)
    {
        if (headIndex >= _heads.length) return false;
        Head storage h = _heads[headIndex];
        return RFC6962.verifyInclusion(leafIndex, h.size, RFC6962.leafHash(entry), path, h.root);
    }

    function head(uint256 i) external view returns (uint64 size, bytes32 root, uint64 acceptedAt) {
        Head storage h = _heads[i];
        return (h.size, h.root, h.acceptedAt);
    }

    function headCount() external view returns (uint256) {
        return _heads.length;
    }

    function latestHead() external view returns (uint256 index, uint64 size, bytes32 root, uint64 acceptedAt) {
        index = _heads.length - 1;
        Head storage h = _heads[index];
        return (index, h.size, h.root, h.acceptedAt);
    }

    function origin() public view returns (string memory) {
        return string(_origin());
    }

    /// @notice The exact bytes the witness signs for (nonce, size, root).
    function witnessMessage(bytes32 nonce, uint64 size, bytes32 root) external view returns (bytes memory) {
        return WitnessPayload.message(_origin(), nonce, size, root);
    }

    // ------------------------------------------------------------------ internal

    function _origin() internal view returns (bytes memory o) {
        uint256 len = ORIGIN_LENGTH;
        bytes32 o0 = ORIGIN_0;
        bytes32 o1 = ORIGIN_1;
        o = new bytes(64);
        assembly ("memory-safe") {
            mstore(add(o, 0x20), o0)
            mstore(add(o, 0x40), o1)
            mstore(o, len)
        }
    }

    function _witnessSigned(uint64 size, bytes32 root, bytes32 nonce, bytes calldata sig)
        internal
        view
        returns (bool)
    {
        if (sig.length != 64) return false;
        bytes32 r = bytes32(sig[0:32]);
        bytes32 s = bytes32(sig[32:64]);
        bytes memory m = WitnessPayload.message(_origin(), nonce, size, root);
        return Ed25519.verifyPrepared(WITNESS_KEY, WITNESS_WX, WITNESS_WY, r, s, m);
    }
}
