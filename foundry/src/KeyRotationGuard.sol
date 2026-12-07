// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @dev ERC-165.
interface IERC165 {
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}

/// @dev Safe v1.4.1 `Guard` (interface id 0xe6d7a83a). `Enum.Operation` is ABI-encoded as uint8, so the selectors match.
interface ISafeGuard is IERC165 {
    function checkTransaction(
        address to,
        uint256 value,
        bytes memory data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes memory signatures,
        address msgSender
    ) external;

    function checkAfterExecution(bytes32 txHash, bool success) external;
}

/// @dev The Safe v1.4.1 views the guard reads (on the calling Safe).
interface IGuardedSafe {
    function getOwners() external view returns (address[] memory);
    function getThreshold() external view returns (uint256);
    function getModulesPaginated(address start, uint256 pageSize)
        external
        view
        returns (address[] memory array, address next);
    function getStorageAt(uint256 offset, uint256 length) external view returns (bytes memory);
    function nonce() external view returns (uint256);
    function getTransactionHash(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address refundReceiver,
        uint256 _nonce
    ) external view returns (bytes32);
}

/// @title KeyRotationGuard
/// @notice Safe v1.4.1 transaction guard for a 1-of-1 Operator Safe: no transaction executes unless it is signed (plain
///         ECDSA) by the sole owner, changes the Safe's configuration only through one `swapOwner` of that signer, and
///         leaves the Safe 1-of-1 with a never-used, code-less owner, this guard, no modules and no fallback handler.
///         The transaction structure is checked before execution and the resulting state after it.
///         Specification: blueprints/03-api-contracts/key-rotation-guard.md.
/// @dev    One instance serves any number of Safes: all state is keyed by `msg.sender` (the Safe). No owner, no admin
///         function, no immutables. Not audited.
contract KeyRotationGuard is ISafeGuard {
    /// @notice Canonical Safe v1.4.1 MultiSendCallOnly: the only permitted DELEGATECALL target.
    address public constant MULTI_SEND_CALL_ONLY = 0x9641d764fc13c8B624c04430C7356C1C7C8102e2;

    address internal constant SENTINEL = address(0x1);
    /// @dev swapOwner(address,address,address)
    bytes4 internal constant SWAP_OWNER = 0xe318b52b;
    /// @dev multiSend(bytes)
    bytes4 internal constant MULTI_SEND = 0x8d80ff0a;
    /// @dev MultiSendCallOnly packed entry header: operation (1) | to (20) | value (32) | data length (32)
    uint256 internal constant ENTRY_HEADER = 0x55;
    /// @dev keccak256("guard_manager.guard.address")
    uint256 internal constant GUARD_SLOT = 0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8;
    /// @dev keccak256("fallback_manager.handler.address")
    uint256 internal constant FALLBACK_HANDLER_SLOT = 0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5;
    /// @dev Transient-storage domain for the per-Safe lock word: (1 << 160) | signer.
    bytes32 internal constant LOCK_DOMAIN = keccak256("KeyRotationGuard.lock");
    uint256 internal constant LOCKED = 1 << 160;

    /// @dev Slot 0. Owners that have authorized an executed transaction of the Safe. Only grows.
    mapping(address safe => mapping(address owner => bool)) internal _used;

    error NestedExecution();
    error DelegateCallNotAllowed(address to);
    error RefundFieldsNotZero();
    error NotSingleOwner();
    error NoPrecheck();
    error ExecutionFailed();
    error ThresholdNotOne();
    error OwnerNotRotated();
    error OwnerReused(address owner);
    error GuardChanged();
    error ModuleEnabled();
    error FallbackHandlerSet();
    error SignatureNotEcdsa();
    error SignerNotOwner(address recovered);
    error MalformedBatch();
    error SelfCallNotAllowed(bytes4 selector);
    error MultipleRotations();
    error RotationOfNonSigner();
    error CallToGuard();
    error SuccessorHasCode(address owner);

    /// @notice True once `owner` has authorized an executed transaction of `safe` under this guard.
    function isUsed(address safe, address owner) external view returns (bool) {
        return _used[safe][owner];
    }

    /// @inheritdoc ISafeGuard
    function checkTransaction(
        address to,
        uint256 value,
        bytes memory data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes memory signatures,
        address
    ) external override {
        uint256 slot = _lockSlot(msg.sender);
        uint256 word;
        assembly {
            word := tload(slot)
        }
        // P1: one guarded execution per Safe at a time (no re-entrant execTransaction)
        if (word != 0) revert NestedExecution();
        // P2: CALL, or DELEGATECALL to MultiSendCallOnly only
        if (operation != 0 && (operation != 1 || to != MULTI_SEND_CALL_ONLY)) revert DelegateCallNotAllowed(to);
        // P3: an inner failure must revert the Safe transaction (GS013); no refund of any kind
        if (safeTxGas != 0 || baseGas != 0 || gasPrice != 0 || gasToken != address(0) || refundReceiver != address(0)) {
            revert RefundFieldsNotZero();
        }
        // P4, P5: 1-of-1, and the signature is the sole owner's (recovered, not assumed)
        address signer = _signer(to, value, data, operation, signatures);
        // P6: during execution the Safe changes its configuration only through one swapOwner of the signer
        _checkStructure(to, data, operation, signer);
        _used[msg.sender][signer] = true;
        assembly {
            tstore(slot, or(LOCKED, signer))
        }
    }

    /// @inheritdoc ISafeGuard
    function checkAfterExecution(bytes32, bool success) external override {
        uint256 slot = _lockSlot(msg.sender);
        uint256 word;
        assembly {
            word := tload(slot)
            tstore(slot, 0)
        }
        // Q0: paired with this Safe's checkTransaction
        if (word == 0) revert NoPrecheck();
        // Q1
        if (!success) revert ExecutionFailed();
        IGuardedSafe safe = IGuardedSafe(msg.sender);
        // Q2: still 1-of-1
        address[] memory owners = safe.getOwners();
        if (owners.length != 1) revert NotSingleOwner();
        if (safe.getThreshold() != 1) revert ThresholdNotOne();
        // Q3, Q4: the signer was replaced by an owner this Safe never had
        address owner = owners[0];
        if (owner == address(uint160(word))) revert OwnerNotRotated();
        if (_used[msg.sender][owner]) revert OwnerReused(owner);
        // Q5: this guard stays installed
        if (_readAddress(safe, GUARD_SLOT) != address(this)) revert GuardChanged();
        // Q6: no module (module transactions are not guarded in Safe v1.4.1)
        (address[] memory modules,) = safe.getModulesPaginated(SENTINEL, 1);
        if (modules.length != 0) revert ModuleEnabled();
        // Q7: no fallback handler (it would open the EIP-1271 signed-module path on Zodiac Roles)
        if (_readAddress(safe, FALLBACK_HANDLER_SLOT) != address(0)) revert FallbackHandlerSet();
        // Q8: the successor is a plain account (no contract owner, no EIP-7702 delegation)
        if (owner.code.length != 0) revert SuccessorHasCode(owner);
    }

    /// @inheritdoc IERC165
    function supportsInterface(bytes4 interfaceId) external pure override returns (bool) {
        return interfaceId == type(ISafeGuard).interfaceId || interfaceId == type(IERC165).interfaceId;
    }

    /// @dev P4, P5. Mirrors Safe v1.4.1 `checkNSignatures` for one signature with v ∈ {27, 28} (ecrecover over the
    ///      transaction hash) or v ∈ {31, 32} (eth_sign); every other form (contract signature, approved hash) and any
    ///      extra signature bytes are refused. The Safe has already incremented its nonce.
    function _signer(address to, uint256 value, bytes memory data, uint8 operation, bytes memory signatures)
        private
        view
        returns (address recovered)
    {
        address owner = _soleOwner();
        if (signatures.length != 65) revert SignatureNotEcdsa();
        bytes32 digest = _safeTxHash(to, value, data, operation);
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := mload(add(signatures, 0x20))
            s := mload(add(signatures, 0x40))
            v := byte(0, mload(add(signatures, 0x60)))
        }
        if (v == 31 || v == 32) {
            digest = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest));
            v -= 4;
        } else if (v != 27 && v != 28) {
            revert SignatureNotEcdsa();
        }
        recovered = ecrecover(digest, v, r, s);
        if (recovered == address(0) || recovered != owner) revert SignerNotOwner(recovered);
    }

    function _soleOwner() private view returns (address) {
        IGuardedSafe safe = IGuardedSafe(msg.sender);
        address[] memory owners = safe.getOwners();
        if (owners.length != 1) revert NotSingleOwner();
        if (safe.getThreshold() != 1) revert ThresholdNotOne();
        return owners[0];
    }

    /// @dev The hash the Safe has just checked: refund fields are zero (P3); the nonce was already incremented.
    function _safeTxHash(address to, uint256 value, bytes memory data, uint8 operation) private view returns (bytes32) {
        IGuardedSafe safe = IGuardedSafe(msg.sender);
        uint256 n = safe.nonce() - 1;
        return safe.getTransactionHash(to, value, data, operation, 0, 0, 0, address(0), address(0), n);
    }

    /// @dev P6. Enumerates every call the transaction makes: the top-level CALL, or each MultiSendCallOnly entry, parsed
    ///      exactly as MultiSendCallOnly v1.4.1 executes it (ABI-decoded `bytes`, packed entries; v1.4.1 calls `to`
    ///      as given, so `to == 0` is a call to address(0), not to the Safe).
    function _checkStructure(address to, bytes memory data, uint8 operation, address signer) private view {
        if (operation == 0) {
            uint256 ptr;
            assembly {
                ptr := add(data, 0x20)
            }
            _checkCall(to, ptr, data.length, signer, false);
            return;
        }
        // DELEGATECALL to MultiSendCallOnly (P2): data = multiSend(bytes transactions)
        if (data.length < 4 || bytes4(data) != MULTI_SEND) revert MalformedBatch();
        bytes memory args = new bytes(data.length - 4);
        assembly {
            mcopy(add(args, 0x20), add(data, 0x24), mload(args))
        }
        bytes memory txs = abi.decode(args, (bytes));
        uint256 len = txs.length;
        uint256 i;
        bool rotated;
        while (i < len) {
            if (len - i < ENTRY_HEADER) revert MalformedBatch();
            uint256 entry;
            uint256 op;
            address target;
            uint256 dataLength;
            assembly {
                entry := add(add(txs, 0x20), i)
                op := shr(0xf8, mload(entry))
                target := shr(0x60, mload(add(entry, 0x01)))
                dataLength := mload(add(entry, 0x35))
            }
            if (op != 0) revert MalformedBatch();
            if (dataLength > len - i - ENTRY_HEADER) revert MalformedBatch();
            rotated = _checkCall(target, entry + ENTRY_HEADER, dataLength, signer, rotated);
            i += ENTRY_HEADER + dataLength;
        }
    }

    /// @dev One call made by the Safe: to the guard never; to the Safe itself only `swapOwner(prev, signer, new)`, once.
    function _checkCall(address target, uint256 ptr, uint256 length, address signer, bool rotated)
        private
        view
        returns (bool)
    {
        if (target == address(this)) revert CallToGuard();
        if (target != msg.sender) return rotated;
        bytes4 selector;
        if (length >= 4) {
            assembly {
                selector := and(mload(ptr), 0xffffffff00000000000000000000000000000000000000000000000000000000)
            }
        }
        if (selector != SWAP_OWNER || length < 100) revert SelfCallNotAllowed(selector);
        if (rotated) revert MultipleRotations();
        uint256 oldOwner;
        assembly {
            oldOwner := mload(add(ptr, 36))
        }
        // Safe v1.4.1 (solc 0.7.6, ABI coder v1) uses the low 160 bits of an address argument
        if (address(uint160(oldOwner)) != signer) revert RotationOfNonSigner();
        return true;
    }

    function _lockSlot(address safe) private pure returns (uint256) {
        return uint256(keccak256(abi.encode(LOCK_DOMAIN, safe)));
    }

    function _readAddress(IGuardedSafe safe, uint256 slot) private view returns (address) {
        return abi.decode(safe.getStorageAt(slot, 1), (address));
    }
}
