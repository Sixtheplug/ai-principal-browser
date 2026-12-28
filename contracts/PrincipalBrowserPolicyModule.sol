// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

import "./interfaces/IPrincipalBrowserInterfaces.sol";

/// @title PrincipalBrowserPolicyModule
/// @notice Monolithic ERC-4337 v0.8 policy firewall for the AI Principal Capital Browser
///         on Robinhood Chain (4663). Designed to run as a single contract well within the
///         96 KB bytecode cap without fragile proxy fragmentation.
///         Enforces target+selector allowlists, ArbSys L2-block velocity caps, 3-condition
///         oracle guards + ERC-8056 uiMultiplier normalization, rolling NAV drawdown stops,
///         off-window liquidity caps, ArbGasInfo ETH runway, and isolated x402 OpEx budgets.
contract PrincipalBrowserPolicyModule {
    uint256 public constant BPS_DENOMINATOR = 10_000;
    uint256 public constant WAD = 1e18;

    enum FirewallState {
        ACTIVE,
        DRAWDOWN_HALT
    }

    struct PolicyParams {
        uint16 maxDailyDrawdownBps;      // e.g. 300 = 3.00%
        uint16 maxSingleAssetBps;        // e.g. 2000 = 20.00%
        uint16 offWindowMaxNotionalBps;  // e.g. 500 = 5.00% outside Mon 02:00 - Sat 02:00 CET/CEST
        uint256 minGasRunwayWei;         // ETH reserve floor for L2 + L1 blob fees
        uint256 opExEpochBudget;         // isolated x402 spend cap per epoch
        uint32 opExEpochDurationSec;     // e.g. 86400 = 24h
        uint32 sequencerGracePeriodSec;  // e.g. 3600s post-outage grace
        uint32 oracleHeartbeatSec;       // e.g. 3600s max feed staleness
        uint32 maxOpsPerL2Block;         // ArbSys.arbBlockNumber() velocity cap
    }

    // Immutable anchors
    address public immutable sovereignAccount;
    IArbSys public immutable arbSys;
    IArbGasInfo public immutable arbGasInfo;
    ISequencerUptimeFeed public sequencerUptimeFeed;

    event SequencerUptimeFeedUpdated(address indexed newFeed);

    // Mutable policy state
    FirewallState public firewallState;
    PolicyParams public params;
    bool public primaryLiquidityOpen;

    uint256 public sessionStartNavUsd18;
    uint256 public latestNavUsd18;
    uint256 public latestNavUpdatedAt;

    // ArbSys L2 block velocity tracking
    uint256 public lastOpL2Block;
    uint32 public opsInCurrentL2Block;

    // Isolated x402 epoch spend tracking
    uint256 public opExEpochStart;
    uint256 public opExSpentInEpoch;

    // Allowlists: target => selector => allowed
    mapping(address => mapping(bytes4 => bool)) public allowedTargetSelectors;
    // Approved Stock Token => Chainlink Tokenized Equity Feed
    mapping(address => IStockTokenFeed) public stockTokenFeeds;

    // Events
    event TargetSelectorPolicyUpdated(address indexed target, bytes4 indexed selector, bool allowed);
    event StockTokenFeedRegistered(address indexed token, address indexed feed);
    event PrimaryLiquidityModeUpdated(bool isOpen);
    event FirewallStateChanged(FirewallState indexed prevState, FirewallState indexed newState, uint256 navUsd18);
    event ExecutionValidated(
        address indexed target,
        bytes4 indexed selector,
        address indexed stockToken,
        uint256 notionalUsd18,
        bool isRiskReducing,
        uint256 arbBlock
    );
    event OpExBudgetConsumed(uint256 amount, uint256 totalSpentInEpoch, uint256 epochBudget);

    // Custom errors (fail-closed)
    error Unauthorized();
    error TargetSelectorNotAllowed(address target, bytes4 selector);
    error FirewallHalted(FirewallState state);
    error VelocityCapExceeded(uint256 arbBlock, uint32 limit);
    error SequencerDown();
    error SequencerGracePeriodActive(uint256 elapsed, uint256 required);
    error UnknownStockToken(address token);
    error OraclePaused(address token);
    error OracleStale(address token, uint256 age, uint256 maxAge);
    error InvalidOraclePrice(address token, int256 price);
    error SingleAssetCapExceeded(uint256 notionalUsd18, uint256 maxAllowedUsd18);
    error OffWindowNotionalCapExceeded(uint256 notionalUsd18, uint256 maxAllowedUsd18);
    error GasRunwayInsufficient(uint256 balanceWei, uint256 requiredWei);
    error OpExEpochBudgetExceeded(uint256 requested, uint256 remaining);
    error ZeroAddress();

    modifier onlySovereign() {
        if (msg.sender != sovereignAccount) revert Unauthorized();
        _;
    }

    constructor(
        address _sovereignAccount,
        address _arbSys,
        address _arbGasInfo,
        address _sequencerUptimeFeed,
        uint256 _initialNavUsd18,
        PolicyParams memory _params
    ) {
        if (
            _sovereignAccount == address(0) ||
            _arbSys == address(0) ||
            _arbGasInfo == address(0)
        ) {
            revert ZeroAddress();
        }
        sovereignAccount = _sovereignAccount;
        arbSys = IArbSys(_arbSys);
        arbGasInfo = IArbGasInfo(_arbGasInfo);
        sequencerUptimeFeed = ISequencerUptimeFeed(_sequencerUptimeFeed);

        params = _params;
        firewallState = FirewallState.ACTIVE;
        primaryLiquidityOpen = true;
        sessionStartNavUsd18 = _initialNavUsd18;
        latestNavUsd18 = _initialNavUsd18;
        latestNavUpdatedAt = block.timestamp;
        opExEpochStart = block.timestamp;
    }

    receive() external payable {}

    function setAllowedTargetSelector(address target, bytes4 selector, bool allowed) external onlySovereign {
        if (target == address(0)) revert ZeroAddress();
        allowedTargetSelectors[target][selector] = allowed;
        emit TargetSelectorPolicyUpdated(target, selector, allowed);
    }

    function registerStockTokenFeed(address token, address feed) external onlySovereign {
        if (token == address(0) || feed == address(0)) revert ZeroAddress();
        stockTokenFeeds[token] = IStockTokenFeed(feed);
        emit StockTokenFeedRegistered(token, feed);
    }

    function setPrimaryLiquidityOpen(bool isOpen) external onlySovereign {
        primaryLiquidityOpen = isOpen;
        emit PrimaryLiquidityModeUpdated(isOpen);
    }

    function setSequencerUptimeFeed(address newFeed) external onlySovereign {
        sequencerUptimeFeed = ISequencerUptimeFeed(newFeed);
        emit SequencerUptimeFeedUpdated(newFeed);
    }

    /// @notice Three-condition oracle guard for Robinhood Chain Stock Tokens.
    ///         If sequencerUptimeFeed is unset (address(0)), skips only the L2 uptime feed lookup
    ///         while keeping oraclePaused(), answer > 0, and heartbeat freshness checks enforced.
    function assertSequencerHealthy() public view {
        if (address(sequencerUptimeFeed) == address(0)) return;
        (, int256 answer, uint256 startedAt,,) = sequencerUptimeFeed.latestRoundData();
        if (answer != 0) revert SequencerDown();
        uint256 elapsed = block.timestamp - startedAt;
        if (elapsed < params.sequencerGracePeriodSec) {
            revert SequencerGracePeriodActive(elapsed, params.sequencerGracePeriodSec);
        }
    }

    /// @notice Normalizes an unadjusted underlying equity price into the ERC-8056 total-return token price.
    function normalizeTotalReturnPriceUsd18(address token, uint256 underlyingPriceUsd18)
        public
        view
        returns (uint256)
    {
        uint256 mult = IERC8056(token).uiMultiplier();
        return (underlyingPriceUsd18 * mult) / WAD;
    }

    /// @notice Reads the validated multiplier-adjusted Stock Token price (1e18 USD).
    function readValidatedTokenPriceUsd18(address token) public view returns (uint256) {
        assertSequencerHealthy();
        IStockTokenFeed feed = stockTokenFeeds[token];
        if (address(feed) == address(0)) revert UnknownStockToken(token);
        // Plain Chainlink aggregators expose no oraclePaused(); treat as not paused (#398).
        try feed.oraclePaused() returns (bool isPaused) {
            if (isPaused) revert OraclePaused(token);
        } catch {}

        (, int256 answer,, uint256 updatedAt,) = feed.latestRoundData();
        if (answer <= 0) revert InvalidOraclePrice(token, answer);
        uint256 age = block.timestamp - updatedAt;
        if (age > params.oracleHeartbeatSec) {
            revert OracleStale(token, age, params.oracleHeartbeatSec);
        }

        uint8 dec = feed.decimals();
        if (dec == 18) return uint256(answer);
        if (dec < 18) return uint256(answer) * (10 ** (18 - dec));
        return uint256(answer) / (10 ** (dec - 18));
    }

    /// @notice Verifies sovereign account ETH runway buffer accounting for L2 + L1 blob fees via ArbGasInfo.
    function checkGasRunway() public view returns (uint256 perL2TxWei, uint256 perL1ByteWei, uint256 accountBalanceWei) {
        (perL2TxWei, perL1ByteWei,,,,) = arbGasInfo.getPricesInWei();
        accountBalanceWei = sovereignAccount.balance;
        if (accountBalanceWei < params.minGasRunwayWei) {
            revert GasRunwayInsufficient(accountBalanceWei, params.minGasRunwayWei);
        }
    }

    /// @notice Records NAV and trips the rolling drawdown circuit breaker if breached.
    function updateNav(uint256 navUsd18) external onlySovereign {
        latestNavUsd18 = navUsd18;
        latestNavUpdatedAt = block.timestamp;

        if (firewallState == FirewallState.ACTIVE && navUsd18 < sessionStartNavUsd18) {
            uint256 ddBps = ((sessionStartNavUsd18 - navUsd18) * BPS_DENOMINATOR) / sessionStartNavUsd18;
            if (ddBps >= params.maxDailyDrawdownBps) {
                firewallState = FirewallState.DRAWDOWN_HALT;
                emit FirewallStateChanged(FirewallState.ACTIVE, FirewallState.DRAWDOWN_HALT, navUsd18);
            }
        }
    }

    function resetSessionNav(uint256 newSessionNavUsd18) external onlySovereign {
        sessionStartNavUsd18 = newSessionNavUsd18;
        latestNavUsd18 = newSessionNavUsd18;
        latestNavUpdatedAt = block.timestamp;
        if (firewallState == FirewallState.DRAWDOWN_HALT) {
            firewallState = FirewallState.ACTIVE;
            emit FirewallStateChanged(FirewallState.DRAWDOWN_HALT, FirewallState.ACTIVE, newSessionNavUsd18);
        }
    }

    /// @notice Fail-closed policy check invoked inside ERC-4337 validateUserOp or pre-trade router.
    ///         Risk-reducing exits remain allowed during DRAWDOWN_HALT and off-window hours.
    function validateExecution(
        address target,
        bytes4 selector,
        address stockToken,
        uint256 tokenAmount,
        bool isRiskReducing
    ) external onlySovereign returns (bool) {
        // 1. Target contract + 4-byte function selector allowlist
        if (!allowedTargetSelectors[target][selector]) {
            revert TargetSelectorNotAllowed(target, selector);
        }

        // 2. ArbSys.arbBlockNumber() L2-block velocity cap (never raw block.number)
        uint256 l2Block = arbSys.arbBlockNumber();
        if (l2Block == lastOpL2Block) {
            if (opsInCurrentL2Block >= params.maxOpsPerL2Block) {
                revert VelocityCapExceeded(l2Block, params.maxOpsPerL2Block);
            }
            unchecked {
                opsInCurrentL2Block += 1;
            }
        } else {
            lastOpL2Block = l2Block;
            opsInCurrentL2Block = 1;
        }

        // 3. Drawdown circuit breaker (risk-reducing exits remain permitted)
        if (firewallState == FirewallState.DRAWDOWN_HALT && !isRiskReducing) {
            revert FirewallHalted(firewallState);
        }

        uint256 notionalUsd18 = 0;
        if (stockToken != address(0)) {
            uint256 tokenPriceUsd18 = readValidatedTokenPriceUsd18(stockToken);
            notionalUsd18 = (tokenAmount * tokenPriceUsd18) / WAD;

            if (!isRiskReducing) {
                checkGasRunway();
                uint256 maxSingle = (latestNavUsd18 * params.maxSingleAssetBps) / BPS_DENOMINATOR;
                if (notionalUsd18 > maxSingle) {
                    revert SingleAssetCapExceeded(notionalUsd18, maxSingle);
                }
                if (!primaryLiquidityOpen) {
                    uint256 maxOff = (latestNavUsd18 * params.offWindowMaxNotionalBps) / BPS_DENOMINATOR;
                    if (notionalUsd18 > maxOff) {
                        revert OffWindowNotionalCapExceeded(notionalUsd18, maxOff);
                    }
                }
            }
        } else if (!isRiskReducing) {
            assertSequencerHealthy();
            checkGasRunway();
        }

        emit ExecutionValidated(target, selector, stockToken, notionalUsd18, isRiskReducing, l2Block);
        return true;
    }

    /// @notice Tracks and enforces isolated per-epoch x402 operating spend budget.
    function consumeOpExBudget(uint256 amount) external onlySovereign returns (uint256 remainingAfter) {
        if (block.timestamp >= opExEpochStart + params.opExEpochDurationSec) {
            opExEpochStart = block.timestamp;
            opExSpentInEpoch = 0;
        }
        uint256 remaining = params.opExEpochBudget - opExSpentInEpoch;
        if (amount > remaining) {
            revert OpExEpochBudgetExceeded(amount, remaining);
        }
        opExSpentInEpoch += amount;
        remainingAfter = params.opExEpochBudget - opExSpentInEpoch;
        emit OpExBudgetConsumed(amount, opExSpentInEpoch, params.opExEpochBudget);
    }
}
