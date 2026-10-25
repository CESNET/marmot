#include "openwrt/uci.h"

extern "C" {
#include <uci.h>
}

#include <algorithm>
#include <cstdlib>
#include <expected>
#include <iterator>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace marmot {

namespace {

// The list node is the first member of an element, and the element is the first member of an
// option and of a section. The macros of uci.h compute the same with casts that the compiler
// warnings reject, so these functions do it with reinterpret_cast.

/// Returns the elements of @p list in order.
std::vector<uci_element*> elementsOf(const uci_list* list) {
    std::vector<uci_element*> elements;
    for (uci_list* node = list->next; node != list; node = node->next) {
        elements.push_back(reinterpret_cast<uci_element*>(node));
    }
    return elements;
}

/// Returns the option that contains @p element.
uci_option* toOption(uci_element* element) { return reinterpret_cast<uci_option*>(element); }

/// Returns the section that contains @p element.
uci_section* toSection(uci_element* element) { return reinterpret_cast<uci_section*>(element); }

/// Returns the option @p name of @p section, or null. Looks at the list itself, not at libuci's
/// lookup, which needs the context and treats names as C strings.
uci_option* findOption(uci_section* section, std::string_view name) {
    const std::vector<uci_element*> elements = elementsOf(&section->options);
    const auto found = std::ranges::find_if(
        elements, [name](const uci_element* element) { return name == element->name; });
    return found == elements.end() ? nullptr : toOption(*found);
}

/// Returns why the last call on @p context failed.
std::string errorText(uci_context* context) {
    char* text = nullptr;
    uci_get_errorstr(context, &text, nullptr);
    std::string result = text != nullptr ? text : "unknown error";
    free(text);
    return result;
}

}  // namespace

std::string_view UciSection::name() const { return section_->e.name; }

std::string_view UciSection::type() const { return section_->type; }

bool UciSection::anonymous() const { return section_->anonymous; }

std::vector<std::string_view> UciSection::optionNames() const {
    std::vector<std::string_view> names;
    std::ranges::transform(
        elementsOf(&section_->options), std::back_inserter(names),
        [](const uci_element* element) { return std::string_view(element->name); });
    return names;
}

std::optional<std::string_view> UciSection::option(std::string_view name) const {
    const uci_option* found = findOption(section_, name);
    if (found == nullptr || found->type != UCI_TYPE_STRING) {
        return std::nullopt;
    }
    return std::string_view(found->v.string);
}

std::vector<std::string_view> UciSection::list(std::string_view name) const {
    std::vector<std::string_view> values;
    uci_option* found = findOption(section_, name);
    if (found == nullptr) {
        return values;
    }
    if (found->type == UCI_TYPE_STRING) {
        values.emplace_back(found->v.string);
        return values;
    }
    std::ranges::transform(elementsOf(&found->v.list), std::back_inserter(values),
                           [](const uci_element* item) { return std::string_view(item->name); });
    return values;
}

std::expected<std::unique_ptr<UciPackage>, std::string> UciPackage::load(const std::string& confdir,
                                                                         const std::string& name) {
    if (name.empty() || name.find('/') != std::string::npos || confdir.empty() ||
        confdir.front() != '/') {
        return std::unexpected("UCI package name must be plain and the directory absolute");
    }
    uci_context* context = uci_alloc_context();
    if (context == nullptr) {
        return std::unexpected("cannot allocate a UCI context");
    }
    // libuci reads staged changes and the override directory for a package that it finds by its
    // name. Loading by the absolute path of the file does neither.
    const std::string path = confdir + "/" + name;
    uci_package* package = nullptr;
    if (uci_load(context, path.c_str(), &package) != UCI_OK) {
        std::string error = "cannot load UCI package " + path + ": " + errorText(context);
        uci_free_context(context);
        return std::unexpected(std::move(error));
    }
    return std::unique_ptr<UciPackage>(new UciPackage(context, package));
}

UciPackage::~UciPackage() { uci_free_context(context_); }

std::vector<UciSection> UciPackage::sections(std::string_view type) const {
    std::vector<UciSection> result;
    for (uci_element* element : elementsOf(&package_->sections)) {
        uci_section* section = toSection(element);
        if (type.empty() || type == section->type) {
            result.push_back(UciSection(section));
        }
    }
    return result;
}

}  // namespace marmot
