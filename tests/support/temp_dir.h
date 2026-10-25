#pragma once

#include <string>
#include <string_view>

namespace marmot::test {

/// A private directory under `/tmp`, removed with its content when the object is destroyed.
///
/// The path stays short, so that it fits a Unix socket address. Aborts if it cannot be created.
class TempDir {
  public:
    /// Creates the directory.
    TempDir();

    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;
    ~TempDir();

    /// Returns the absolute path of the directory, without a trailing slash.
    const std::string& path() const { return path_; }

    /// Returns the absolute path of the entry @p name below the directory.
    std::string file(std::string_view name) const;

    /// Writes @p content to the file @p name below the directory, replacing the file.
    ///
    /// Aborts if it fails.
    void write(std::string_view name, std::string_view content) const;

  private:
    std::string path_;  ///< The directory, created by the constructor.
};

}  // namespace marmot::test
