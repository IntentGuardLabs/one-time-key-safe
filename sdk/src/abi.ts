/** Minimal ABIs for the canonical contracts (shapes: blueprints/03-api-contracts). */
import { parseAbi } from "viem";

export const safeAbi = parseAbi([
  "function setup(address[] owners, uint256 threshold, address to, bytes data, address fallbackHandler, address paymentToken, uint256 payment, address paymentReceiver)",
  "function execTransaction(address to, uint256 value, bytes data, uint8 operation, uint256 safeTxGas, uint256 baseGas, uint256 gasPrice, address gasToken, address refundReceiver, bytes signatures) payable returns (bool)",
  "function getTransactionHash(address to, uint256 value, bytes data, uint8 operation, uint256 safeTxGas, uint256 baseGas, uint256 gasPrice, address gasToken, address refundReceiver, uint256 nonce) view returns (bytes32)",
  "function nonce() view returns (uint256)",
  "function getOwners() view returns (address[])",
  "function getThreshold() view returns (uint256)",
  "function isOwner(address owner) view returns (bool)",
  "function isModuleEnabled(address module) view returns (bool)",
  "function getModulesPaginated(address start, uint256 pageSize) view returns (address[] array, address next)",
  "function VERSION() view returns (string)",
  "function swapOwner(address prevOwner, address oldOwner, address newOwner)",
  "function enableModule(address module)",
  "function setGuard(address guard)",
  "function simulateAndRevert(address targetContract, bytes calldataPayload)",
  "event ExecutionSuccess(bytes32 indexed txHash, uint256 payment)",
  "event ExecutionFailure(bytes32 indexed txHash, uint256 payment)",
  "event AddedOwner(address indexed owner)",
  "event RemovedOwner(address indexed owner)",
  "event ChangedThreshold(uint256 threshold)",
  "event EnabledModule(address indexed module)",
  "event DisabledModule(address indexed module)",
  "event ChangedGuard(address indexed guard)",
  "event ChangedFallbackHandler(address indexed handler)",
  "event ExecutionFromModuleSuccess(address indexed module)",
  "event ExecutionFromModuleFailure(address indexed module)",
  "error GS(string)",
]);

export const safeProxyFactoryAbi = parseAbi([
  "function createProxyWithNonce(address singleton, bytes initializer, uint256 saltNonce) returns (address proxy)",
  "event ProxyCreation(address indexed proxy, address singleton)",
]);

export const multiSendAbi = parseAbi(["function multiSend(bytes transactions) payable"]);

export const simulateTxAccessorAbi = parseAbi([
  "function simulate(address to, uint256 value, bytes data, uint8 operation) returns (uint256 estimate, bool success, bytes returnData)",
]);

export const rolesAbi = parseAbi([
  "function setUp(bytes initParams)",
  "function owner() view returns (address)",
  "function avatar() view returns (address)",
  "function target() view returns (address)",
  "function isModuleEnabled(address module) view returns (bool)",
  "function getModulesPaginated(address start, uint256 pageSize) view returns (address[] array, address next)",
  "function assignRoles(address module, bytes32[] roleKeys, bool[] memberOf)",
  "function disableModule(address prevModule, address module)",
  "function execTransactionWithRole(address to, uint256 value, bytes data, uint8 operation, bytes32 roleKey, bool shouldRevert) returns (bool success)",
  "error NoMembership()",
  "error ConditionViolation(uint8 status, bytes32 info)",
  "error ModuleTransactionFailed()",
  "error NotAuthorized(address sender)",
  "error OwnableUnauthorizedAccount(address account)",
  "error FunctionSignatureTooShort()",
  "error MalformedMultiEntrypoint()",
  "error ArraysDifferentLength()",
  "event AssignRoles(address module, bytes32[] roleKeys, bool[] memberOf)",
  "event AllowTarget(bytes32 roleKey, address targetAddress, uint8 options)",
  "event RevokeTarget(bytes32 roleKey, address targetAddress)",
  "event ScopeTarget(bytes32 roleKey, address targetAddress)",
  "event AllowFunction(bytes32 roleKey, address targetAddress, bytes4 selector, uint8 options)",
  "event RevokeFunction(bytes32 roleKey, address targetAddress, bytes4 selector)",
  "event ScopeFunction(bytes32 roleKey, address targetAddress, bytes4 selector, (uint8 parent, uint8 paramType, uint8 operator, bytes compValue)[] conditions, uint8 options)",
  "event SetAllowance(bytes32 allowanceKey, uint128 balance, uint128 maxRefill, uint128 refill, uint64 period, uint64 timestamp)",
  "event SetUnwrapAdapter(address to, bytes4 selector, address adapter)",
  "event SetDefaultRole(address module, bytes32 defaultRoleKey)",
  "event EnabledModule(address module)",
  "event DisabledModule(address module)",
  "event OwnershipTransferred(address indexed previousOwner, address indexed newOwner)",
  "event AvatarSet(address indexed previousAvatar, address indexed newAvatar)",
  "event TargetSet(address indexed previousTarget, address indexed newTarget)",
]);

export const moduleProxyFactoryAbi = parseAbi([
  "function deployModule(address masterCopy, bytes initializer, uint256 saltNonce) returns (address proxy)",
  "event ModuleProxyCreation(address indexed proxy, address indexed masterCopy)",
]);

/** Roles V2.1 ConditionViolation status enum (contracts/PermissionChecker.sol). */
export const ROLES_STATUS = [
  "Ok",
  "DelegateCallNotAllowed",
  "TargetAddressNotAllowed",
  "FunctionNotAllowed",
  "SendNotAllowed",
  "OrViolation",
  "NorViolation",
  "ParameterNotAllowed",
  "ParameterLessThanAllowed",
  "ParameterGreaterThanAllowed",
  "ParameterNotAMatch",
  "NotEveryArrayElementPasses",
  "NoArrayElementPasses",
  "ParameterNotSubsetOfAllowed",
  "BitmaskOverflow",
  "BitmaskNotAllowed",
  "CustomConditionViolation",
  "AllowanceExceeded",
  "CallAllowanceExceeded",
  "EtherAllowanceExceeded",
] as const;
