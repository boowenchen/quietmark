// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IERC8004Identity, IERC8004Reputation} from "../../src/IQuietmarkRatings.sol";

/// @notice Faithful local mock of ERC-8004 IdentityRegistry (chain 97 behavior) for offline unit/invariant tests.
contract MockERC8004Identity is IERC8004Identity {
    uint256 private _nextId = 1;
    mapping(uint256 => address) private _owners;
    mapping(uint256 => address) private _wallets;
    mapping(uint256 => address) private _tokenApprovals;
    mapping(address => mapping(address => bool)) private _operatorApprovals;

    error NonexistentToken(uint256 agentId);
    error AlreadyMinted(uint256 agentId);
    error NotAuthorized();

    function register() external returns (uint256 agentId) {
        agentId = _nextId++;
        while (_owners[agentId] != address(0)) {
            agentId = _nextId++;
        }
        _owners[agentId] = msg.sender;
        _wallets[agentId] = msg.sender;
    }

    function mint(uint256 agentId, address owner_) external {
        if (_owners[agentId] != address(0)) revert AlreadyMinted(agentId);
        _owners[agentId] = owner_;
        _wallets[agentId] = owner_;
    }

    function ownerOf(uint256 agentId) public view returns (address o) {
        o = _owners[agentId];
        if (o == address(0)) revert NonexistentToken(agentId);
    }

    function getAgentWallet(uint256 agentId) external view returns (address) {
        ownerOf(agentId);
        return _wallets[agentId];
    }

    function setAgentWallet(uint256 agentId, address newWallet) external {
        if (!isAuthorizedOrOwner(msg.sender, agentId)) revert NotAuthorized();
        _wallets[agentId] = newWallet;
    }

    function approve(address to, uint256 agentId) external {
        address o = ownerOf(agentId);
        if (msg.sender != o && !_operatorApprovals[o][msg.sender]) revert NotAuthorized();
        _tokenApprovals[agentId] = to;
    }

    function setApprovalForAll(address operator, bool approved) external {
        _operatorApprovals[msg.sender][operator] = approved;
    }

    function isAuthorizedOrOwner(address spender, uint256 agentId) public view returns (bool) {
        address o = ownerOf(agentId);
        return spender == o || _tokenApprovals[agentId] == spender || _operatorApprovals[o][spender];
    }

    /// @notice Mirrors official ERC-8004: transfer clears token approval and resets agentWallet to address(0).
    function transferFrom(address from, address to, uint256 agentId) external {
        if (ownerOf(agentId) != from) revert NotAuthorized();
        if (!isAuthorizedOrOwner(msg.sender, agentId)) revert NotAuthorized();
        _owners[agentId] = to;
        _tokenApprovals[agentId] = address(0);
        _wallets[agentId] = address(0);
    }
}

/// @notice Faithful local mock of ERC-8004 ReputationRegistry (chain 97 behavior) for offline tests.
contract MockERC8004Reputation is IERC8004Reputation {
    struct Feedback {
        int128 value;
        uint8 valueDecimals;
        string tag1;
        string tag2;
    }

    IERC8004Identity public immutable identity;
    bool public burnGasOnFeedback;
    bool public revertOnFeedback;

    mapping(uint256 => mapping(address => Feedback[])) private _feedback;

    error SelfFeedbackNotAllowed();
    error ForcedRevert();

    constructor(IERC8004Identity identity_) {
        identity = identity_;
    }

    function setBurnGas(bool on) external {
        burnGasOnFeedback = on;
    }

    function setForceRevert(bool on) external {
        revertOnFeedback = on;
    }

    function giveFeedback(
        uint256 agentId,
        int128 value,
        uint8 valueDecimals,
        string calldata tag1,
        string calldata tag2,
        string calldata,
        string calldata,
        bytes32
    ) external {
        if (revertOnFeedback) revert ForcedRevert();
        if (burnGasOnFeedback) {
            uint256 x = 1;
            while (true) {
                x = uint256(keccak256(abi.encodePacked(x)));
            }
        }
        // Official ERC-8004 blocks feedback from the agent's owner or approved operator.
        if (identity.isAuthorizedOrOwner(msg.sender, agentId)) revert SelfFeedbackNotAllowed();
        _feedback[agentId][msg.sender].push(Feedback({
            value: value,
            valueDecimals: valueDecimals,
            tag1: tag1,
            tag2: tag2
        }));
    }

    function getSummary(
        uint256 agentId,
        address[] calldata clientAddresses,
        string calldata tag1,
        string calldata tag2
    ) external view returns (uint64 count, int128 summaryValue, uint8 summaryValueDecimals) {
        int256 total = 0;
        for (uint256 i = 0; i < clientAddresses.length; i++) {
            Feedback[] storage list = _feedback[agentId][clientAddresses[i]];
            for (uint256 j = 0; j < list.length; j++) {
                if (bytes(tag1).length != 0 && keccak256(bytes(list[j].tag1)) != keccak256(bytes(tag1))) continue;
                if (bytes(tag2).length != 0 && keccak256(bytes(list[j].tag2)) != keccak256(bytes(tag2))) continue;
                count += 1;
                total += int256(list[j].value);
            }
        }
        if (count > 0) {
            // casting to 'int128' is safe because each rating is 0..100
            // forge-lint: disable-next-line(unsafe-typecast)
            summaryValue = int128(total / int256(uint256(count)));
        }
        summaryValueDecimals = 0;
    }
}
