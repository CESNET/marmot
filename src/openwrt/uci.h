#pragma once

#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "openwrt/c_types.h"

namespace marmot {

/// A section of a loaded UCI package.
///
/// A cheap view, valid while the UciPackage that it came from exists, as are the strings that it
/// returns.
class UciSection {
  public:
    /// Returns the name. An anonymous section has a generated one.
    std::string_view name() const;

    /// Returns the type, the word after `config`.
    std::string_view type() const;

    /// Tells whether the section has no name in the file.
    bool anonymous() const;

    /// Returns the names of all options of the section in file order.
    std::vector<std::string_view> optionNames() const;

    /// Returns the value of the option @p name, or std::nullopt if the section has no such
    /// option or the option is a list.
    std::optional<std::string_view> option(std::string_view name) const;

    /// Returns the values of the list @p name in file order, none if there is no such option.
    ///
    /// An option with a single value counts as a list of one value.
    std::vector<std::string_view> list(std::string_view name) const;

  private:
    friend class UciPackage;

    /// Wraps @p section, which is not null.
    explicit UciSection(uci_section* section) : section_(section) {}

    uci_section* section_;  ///< Owned by the package, only read.
};

/// One UCI package (a config file) read from a directory.
///
/// It is a snapshot taken by load(): only the file itself counts. Changes that are staged but not
/// committed and the override directory of libuci are not used, and later edits of the file are
/// not seen. libuci parses strictly, so one syntax error fails the whole package.
class UciPackage {
  public:
    /// Reads the package @p name from the file of that name in the absolute directory @p confdir.
    ///
    /// Returns the reason (missing file, syntax error, a name with a slash, a relative
    /// directory) as the error.
    static std::expected<std::unique_ptr<UciPackage>, std::string> load(const std::string& confdir,
                                                                        const std::string& name);

    UciPackage(const UciPackage&) = delete;
    UciPackage& operator=(const UciPackage&) = delete;
    ~UciPackage();

    /// Returns the sections of the type @p type in file order, all sections if it is empty.
    std::vector<UciSection> sections(std::string_view type = {}) const;

  private:
    /// Takes over @p context, which holds the loaded package @p package.
    UciPackage(uci_context* context, uci_package* package) : context_(context), package_(package) {}

    uci_context* context_;  ///< Owns the package and everything below it.
    uci_package* package_;  ///< Loaded into context_.
};

}  // namespace marmot
