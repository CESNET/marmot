#pragma once

#include <vector>

#include "core/event_bus.h"
#include "core/events.h"

namespace marmot::test {

/// Records every domain event published on a bus, by type.
///
/// The bus must outlive the recorder.
class EventRecorder {
  public:
    /// Subscribes to all event types of @p bus.
    explicit EventRecorder(EventBus& bus) {
        subs_.push_back(
            bus.subscribe<DeviceAdded>([this](const DeviceAdded& e) { added.push_back(e); }));
        subs_.push_back(
            bus.subscribe<DeviceRemoved>([this](const DeviceRemoved& e) { removed.push_back(e); }));
        subs_.push_back(bus.subscribe<PresenceChanged>(
            [this](const PresenceChanged& e) { presence.push_back(e); }));
        subs_.push_back(bus.subscribe<AddressAssigned>(
            [this](const AddressAssigned& e) { assigned.push_back(e); }));
        subs_.push_back(bus.subscribe<AttachmentChanged>(
            [this](const AttachmentChanged& e) { attachment.push_back(e); }));
        subs_.push_back(
            bus.subscribe<LinkChanged>([this](const LinkChanged& e) { link.push_back(e); }));
        subs_.push_back(bus.subscribe<InterfaceChanged>(
            [this](const InterfaceChanged& e) { interface.push_back(e); }));
        subs_.push_back(
            bus.subscribe<ServiceOpened>([this](const ServiceOpened& e) { service.push_back(e); }));
    }

    EventRecorder(const EventRecorder&) = delete;
    EventRecorder& operator=(const EventRecorder&) = delete;
    ~EventRecorder() = default;

    /// Forgets the events recorded so far.
    void clear() {
        added.clear();
        removed.clear();
        presence.clear();
        assigned.clear();
        attachment.clear();
        link.clear();
        interface.clear();
        service.clear();
    }

    std::vector<DeviceAdded> added;             ///< DeviceAdded events.
    std::vector<DeviceRemoved> removed;         ///< DeviceRemoved events.
    std::vector<PresenceChanged> presence;      ///< PresenceChanged events.
    std::vector<AddressAssigned> assigned;      ///< AddressAssigned events.
    std::vector<AttachmentChanged> attachment;  ///< AttachmentChanged events.
    std::vector<LinkChanged> link;              ///< LinkChanged events.
    std::vector<InterfaceChanged> interface;    ///< InterfaceChanged events.
    std::vector<ServiceOpened> service;         ///< ServiceOpened events.

  private:
    std::vector<Subscription> subs_;  ///< Keeps the subscriptions alive.
};

}  // namespace marmot::test
