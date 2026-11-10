#pragma once

#include <optional>
#include <string>
#include <string_view>

#include "email/smtp_session.h"

namespace marmot::email {

/// Returns @p request as the JSON object that the helper reads from its standard input, with the
/// members `server`, `port`, `security` (`starttls` or `tls`), `username`, `password`, `from`,
/// `to` (an array) and `message`. The name for EHLO is the helper's own business.
std::string smtpRequestJson(const SmtpRequest& request);

/// Reads the request that smtpRequestJson() wrote, or returns std::nullopt if @p json is not one.
std::optional<SmtpRequest> parseSmtpRequest(std::string_view json);

/// Returns @p result as the JSON object that the helper writes to its standard output, with the
/// members `outcome` (`delivered`, `retry` or `dropped`) and `error`.
std::string smtpAnswerJson(const SmtpResult& result);

/// Reads the answer that smtpAnswerJson() wrote. A text that is no answer gives a retry with
/// the error "the SMTP helper failed".
SmtpResult parseSmtpAnswer(std::string_view json);

}  // namespace marmot::email
