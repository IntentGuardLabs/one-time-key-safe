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
}

/// @title KeyRotationGuard
/// @notice Safe v1.4.1 transaction guard for a 1-of-1 Operator Safe: no transaction executes unless it replaces the
///         owner that signed it with an owner this Safe never had, and leaves the Safe 1-of-1 with this guard, no
///         modules and no fallback handler. Specification: blueprints/03-api-contracts/key-rotation-guard.md.
/// @dev    One instance serves any number of Safes: all state is keyed by `msg.sender` (the Safe). No owner, no admin
///         function, no immutables. Not audited.
contract KeyRotationGuard is ISafeGuard {
    /// @notice Canonical Safe v1.4.1 MultiSendCallOnly: the only permitted DELEGATECALL target.
    address public constant MULTI_SEND_CALL_ONLY = 0x9641d764fc13c8B624c04430C7356C1C7C8102e2;

    address internal constant SENTINEL = address(0x1);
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

    /// @notice True once `owner` has authorized an executed transaction of `safe` under this guard.
    function isUsed(address safe, address owner) external view returns (bool) {
        return _used[safe][owner];
    }

    /// @inheritdoc ISafeGuard
    function checkTransaction(
        address to,
        uint256,
        bytes memory,
        uint8 operation,
        uint256 safeTxGas,
        uint256,
        uint256 gasPrice,
        address,
        address payable,
        bytes memory,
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
        // P3: an inner failure must revert the Safe transaction (GS013) and no refund is paid
        if (safeTxGas != 0 || gasPrice != 0) revert RefundFieldsNotZero();
        // P4: 1-of-1; the sole owner is the signer
        address[] memory owners = IGuardedSafe(msg.sender).getOwners();
        if (owners.length != 1) revert NotSingleOwner();
        address signer = owners[0];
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
    }

    /// @inheritdoc IERC165
    function supportsInterface(bytes4 interfaceId) external pure override returns (bool) {
        return interfaceId == type(ISafeGuard).interfaceId || interfaceId == type(IERC165).interfaceId;
    }

    function _lockSlot(address safe) private pure returns (uint256) {
        return uint256(keccak256(abi.encode(LOCK_DOMAIN, safe)));
    }

    function _readAddress(IGuardedSafe safe, uint256 slot) private view returns (address) {
        return abi.decode(safe.getStorageAt(slot, 1), (address));
    }
}
