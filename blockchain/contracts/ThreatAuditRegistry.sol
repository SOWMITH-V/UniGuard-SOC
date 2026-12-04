// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title ThreatAuditRegistry
 * @notice Tamper-evident registry for canonical SHA-256 hashes of security events.
 * @dev Stores only event identifiers, SHA-256 digests, and timestamps.
 *      Never store PCAP files, packet payloads, or sensitive IPs on-chain.
 */
contract ThreatAuditRegistry {
    struct AuditRecord {
        bytes32 eventHash;
        uint256 registeredAt;
        address registrar;
        bool exists;
    }

    mapping(string => AuditRecord) private _records;
    string[] private _eventIds;

    event ThreatEventRegistered(
        string eventUid,
        bytes32 indexed eventHash,
        uint256 registeredAt,
        address indexed registrar
    );

    /**
     * @notice Register a new canonical security-event hash on-chain.
     * @param eventUid Unique event identifier (e.g. evt_...).
     * @param eventHash SHA-256 digest of the canonical security event JSON.
     */
    function registerEvent(
        string calldata eventUid,
        bytes32 eventHash
    ) external {
        require(bytes(eventUid).length > 0, "eventUid cannot be empty");
        require(eventHash != bytes32(0), "eventHash cannot be zero");
        require(!_records[eventUid].exists, "Event already registered");

        _records[eventUid] = AuditRecord({
            eventHash: eventHash,
            registeredAt: block.timestamp,
            registrar: msg.sender,
            exists: true
        });
        _eventIds.push(eventUid);

        emit ThreatEventRegistered(
            eventUid,
            eventHash,
            block.timestamp,
            msg.sender
        );
    }

    /**
     * @notice Retrieve stored audit record for an event identifier.
     */
    function getEvent(
        string calldata eventUid
    )
        external
        view
        returns (
            bytes32 eventHash,
            uint256 registeredAt,
            address registrar,
            bool exists
        )
    {
        AuditRecord memory rec = _records[eventUid];
        return (rec.eventHash, rec.registeredAt, rec.registrar, rec.exists);
    }

    /**
     * @notice Verify whether an expected SHA-256 hash matches the on-chain record.
     */
    function verifyEvent(
        string calldata eventUid,
        bytes32 expectedHash
    )
        external
        view
        returns (
            bool exists,
            bool matches,
            bytes32 storedHash,
            uint256 registeredAt
        )
    {
        AuditRecord memory rec = _records[eventUid];
        return (
            rec.exists,
            rec.exists && rec.eventHash == expectedHash,
            rec.eventHash,
            rec.registeredAt
        );
    }

    /**
     * @notice Return total number of registered security events.
     */
    function totalEvents() external view returns (uint256) {
        return _eventIds.length;
    }
}
