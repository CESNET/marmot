// marmotd: the network monitoring daemon.

#include <cstdio>
#include <string>
#include <string_view>
#include <vector>

#include "daemon/daemon.h"
#include "daemon/log.h"
#include "daemon/options.h"
#include "openwrt/http_helper.h"
#include "openwrt/uloop.h"

int main(int argc, char** argv) {
    // Internal: the HTTP requests are sent by this program started again, so that a slow name
    // lookup cannot hold the main loop (see HelperHttpClient). It is not an option of the daemon.
    if (argc == 3 && std::string_view(argv[1]) == "--http-request") {
        return marmot::runHttpHelper(argv[2]);
    }
    std::vector<std::string_view> args;
    for (int i = 1; i < argc; ++i) {
        args.emplace_back(argv[i]);
    }
    const auto options = marmot::parseOptions(args);
    if (!options) {
        std::fprintf(stderr, "marmotd: %s\n%s", options.error().c_str(),
                     marmot::usageText().c_str());
        return 2;
    }
    if (options->help) {
        std::fputs(marmot::usageText().c_str(), stdout);
        return 0;
    }
    marmot::initLog(options->log_stderr);

    // The loop first, because the daemon's timers need it, and last to go, because they do too.
    auto loop = marmot::Uloop::create();
    if (!loop) {
        marmot::logError(loop.error());
        return 1;
    }
    marmot::Daemon daemon(*options);
    daemon.start();
    // A SIGTERM or SIGINT ends the loop. Whatever the signal, the state is written.
    const int signal = marmot::Uloop::run();
    daemon.shutdown();
    if (signal == 0 && daemon.exitCode() == 0) {
        // Nobody asked for the end. libubus ends the loop when it loses ubusd.
        marmot::logError("the main loop ended without a signal, the ubus connection was lost");
        return 1;
    }
    return daemon.exitCode();
}
