package com.packetsniffer.filter;

import com.packetsniffer.model.Packet;

/**
 * Interface for all packet filters.
 *
 * OOP concepts demonstrated:
 * - Interface: defines a contract that all filter types must follow
 * - Polymorphism: any filter can be used wherever Filterable is expected
 * - Strategy pattern: filters are interchangeable at runtime
 */
public interface Filterable {

    /**
     * Tests whether a packet matches this filter's criteria.
     * @param packet the packet to test
     * @return true if the packet passes the filter
     */
    boolean matches(Packet packet);

    /**
     * Returns a human-readable description of this filter.
     */
    String getDescription();
}
