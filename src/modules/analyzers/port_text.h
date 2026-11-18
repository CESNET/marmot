#pragma once

#include <string>

#include "core/alert_manager.h"
#include "core/subject.h"

namespace marmot {

/// Returns the name of @p port for people: the port, with the switch if it is on one.
std::string portText(const PortRef& port);

/// Returns the details that tell which port an alert is about.
Details portDetails(const PortRef& port);

}  // namespace marmot
