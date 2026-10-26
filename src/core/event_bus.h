#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <tuple>
#include <utility>

#include "core/events.h"

namespace marmot {

class EventBus;

/// A handle that keeps a subscription alive (destroying it unsubscribes).
///
/// The bus must outlive the handles it gave out.
class Subscription {
  public:
    /// Creates an empty handle that is subscribed to nothing.
    Subscription() = default;
    ~Subscription() { reset(); }

    Subscription(const Subscription&) = delete;
    Subscription& operator=(const Subscription&) = delete;
    /// Takes over the subscription of @p other, which becomes empty.
    Subscription(Subscription&& other) noexcept
        : bus_(std::exchange(other.bus_, nullptr)), id_(other.id_), remove_(other.remove_) {}
    /// Unsubscribes, then takes over the subscription of @p other, which becomes empty.
    Subscription& operator=(Subscription&& other) noexcept {
        if (this != &other) {
            reset();
            bus_ = std::exchange(other.bus_, nullptr);
            id_ = other.id_;
            remove_ = other.remove_;
        }
        return *this;
    }

    /// Unsubscribes now. Does nothing on an empty handle.
    void reset() {
        if (bus_ != nullptr) {
            remove_(*bus_, id_);
            bus_ = nullptr;
        }
    }

  private:
    friend class EventBus;

    /// Removes a subscription from the bus (one instance per event type).
    using Remover = void (*)(EventBus&, uint64_t);

    /// Creates the handle for subscriber @p id of @p bus. @p remove drops it again.
    Subscription(EventBus& bus, uint64_t id, Remover remove)
        : bus_(&bus), id_(id), remove_(remove) {}

    EventBus* bus_ = nullptr;   ///< Null when empty.
    uint64_t id_ = 0;           ///< Identifies the subscriber among the subscribers of its type.
    Remover remove_ = nullptr;  ///< Set when bus_ is.
};

/// Delivers the domain events from the Inventory to their subscribers.
///
/// Subscription is per event type and dispatch is synchronous, in subscription order. A handler
/// may subscribe, drop any subscription, including its own, and publish. A dropped subscriber is
/// not called afterwards, and a new one is not called for the event in progress.
class EventBus {
  public:
    EventBus() = default;
    ~EventBus() = default;
    EventBus(const EventBus&) = delete;
    EventBus& operator=(const EventBus&) = delete;

    /// Calls @p handler for every published event of type @p E until the handle is reset.
    ///
    /// @p E is one of the types in `core/events.h`. Other types do not compile.
    /// @tparam E Event type.
    template <typename E>
    [[nodiscard]] Subscription subscribe(std::move_only_function<void(const E&)> handler) {
        auto& slots = std::get<std::deque<Slot<E>>>(slots_);
        const uint64_t id = next_id_++;
        slots.push_back(Slot<E>{.id = id, .removed = false, .handler = std::move(handler)});
        return Subscription(*this, id, &EventBus::remove<E>);
    }

    /// Calls the subscribers of @p E with @p event.
    /// @tparam E Event type.
    template <typename E>
    void publish(const E& event) {
        auto& slots = std::get<std::deque<Slot<E>>>(slots_);
        // Slots added by handlers are not called for this event.
        const size_t count = slots.size();
        ++dispatching_;
        for (size_t i = 0; i < count; ++i) {
            Slot<E>& slot = slots[i];
            if (!slot.removed) {
                slot.handler(event);
            }
        }
        --dispatching_;
        if (dispatching_ == 0) {
            // A handler may have dropped subscriptions of any type.
            std::apply([](auto&... all) { (eraseRemoved(all), ...); }, slots_);
        }
    }

  private:
    /// One subscriber.
    /// @tparam E Event type.
    template <typename E>
    struct Slot {
        uint64_t id;                                      ///< Identifies the subscriber.
        bool removed;                                     ///< Dropped while a dispatch was running.
        std::move_only_function<void(const E&)> handler;  ///< Called for each event.
    };

    /// Drops the subscriber @p id (deferred while a dispatch is running).
    template <typename E>
    static void remove(EventBus& bus, uint64_t id) {
        auto& slots = std::get<std::deque<Slot<E>>>(bus.slots_);
        const auto slot = std::ranges::find(slots, id, &Slot<E>::id);
        if (slot != slots.end()) {
            slot->removed = true;
        }
        if (bus.dispatching_ == 0) {
            eraseRemoved(slots);
        }
    }

    /// Erases the slots marked as removed.
    template <typename E>
    static void eraseRemoved(std::deque<Slot<E>>& slots) {
        std::erase_if(slots, [](const Slot<E>& slot) { return slot.removed; });
    }

    // Deques: adding a slot does not move the ones whose handlers are running. Slots are only
    // erased when no dispatch is running (then of all types), so a handler may drop its own
    // subscription and one of another type is destroyed when the dispatch ends.
    std::tuple<std::deque<Slot<DeviceAdded>>, std::deque<Slot<PresenceChanged>>,
               std::deque<Slot<AddressAssigned>>, std::deque<Slot<AttachmentChanged>>,
               std::deque<Slot<LinkChanged>>, std::deque<Slot<InterfaceChanged>>,
               std::deque<Slot<ServiceOpened>>>
        slots_;                 ///< Subscribers in subscription order, per event type.
    unsigned dispatching_ = 0;  ///< Nesting depth of publish() calls, over all types.
    uint64_t next_id_ = 1;      ///< Next subscription id.
};

}  // namespace marmot
