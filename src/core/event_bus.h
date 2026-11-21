#pragma once

#include <cstdint>
#include <functional>
#include <tuple>
#include <utility>
#include <vector>

#include "core/contract.h"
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

/// Delivers the domain events from the Inventory and the API and the samples of the sources to
/// their subscribers.
///
/// Subscription is per event type and dispatch is synchronous, in subscription order. A handler
/// may publish, also an event of its own type, but must not subscribe or drop a subscription,
/// which aborts. Subscriptions are made and dropped outside of a dispatch.
class EventBus {
  public:
    EventBus() = default;
    ~EventBus() = default;
    EventBus(const EventBus&) = delete;
    EventBus& operator=(const EventBus&) = delete;

    /// Calls @p handler for every published event of type @p E until the handle is reset.
    ///
    /// @p E is one of the types in `core/events.h`. Other types do not compile. Aborts during a
    /// dispatch.
    /// @tparam E Event type.
    template <typename E>
    [[nodiscard]] Subscription subscribe(std::move_only_function<void(const E&)> handler) {
        if (dispatching_ > 0) {
            contractViolation("EventBus::subscribe: called during a dispatch");
        }
        const uint64_t id = next_id_++;
        std::get<std::vector<Slot<E>>>(slots_).push_back(
            Slot<E>{.id = id, .handler = std::move(handler)});
        return Subscription(*this, id, &EventBus::remove<E>);
    }

    /// Calls the subscribers of @p E with @p event.
    /// @tparam E Event type.
    template <typename E>
    void publish(const E& event) {
        // Publishing from a handler is safe, because nothing changes the slots during a dispatch.
        ++dispatching_;
        for (Slot<E>& slot : std::get<std::vector<Slot<E>>>(slots_)) {
            slot.handler(event);
        }
        --dispatching_;
    }

  private:
    /// One subscriber.
    /// @tparam E Event type.
    template <typename E>
    struct Slot {
        uint64_t id;                                      ///< Identifies the subscriber.
        std::move_only_function<void(const E&)> handler;  ///< Called for each event.
    };

    /// Drops the subscriber @p id. Aborts during a dispatch.
    template <typename E>
    static void remove(EventBus& bus, uint64_t id) {
        if (bus.dispatching_ > 0) {
            contractViolation("Subscription: dropped during a dispatch");
        }
        std::erase_if(std::get<std::vector<Slot<E>>>(bus.slots_),
                      [id](const Slot<E>& slot) { return slot.id == id; });
    }

    std::tuple<std::vector<Slot<DeviceAdded>>, std::vector<Slot<DeviceRemoved>>,
               std::vector<Slot<PresenceChanged>>, std::vector<Slot<AddressAssigned>>,
               std::vector<Slot<AttachmentChanged>>, std::vector<Slot<LinkChanged>>,
               std::vector<Slot<AlertDisregarded>>, std::vector<Slot<InterfaceChanged>>,
               std::vector<Slot<ServiceOpened>>, std::vector<Slot<SystemSample>>,
               std::vector<Slot<TrafficSample>>, std::vector<Slot<RadioSample>>,
               std::vector<Slot<WanSample>>, std::vector<Slot<InputReleased>>>
        slots_;                 ///< Subscribers in subscription order, per event type.
    unsigned dispatching_ = 0;  ///< Nesting depth of publish() calls, only for the contract.
    uint64_t next_id_ = 1;      ///< Next subscription id.
};

}  // namespace marmot
