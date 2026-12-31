#include "../dinput8/module_snapshot.hpp"
#include <atomic>
#include <cstdlib>
#include <iostream>
#include <thread>

#define CHECK(expr) do { if (!(expr)) { \
    std::cerr << "Failed at line " << __LINE__ << ": " #expr << "\n"; \
    std::abort(); } } while (false)

int main() {
    using n2ml::SnapshotResult;
    n2ml::ModuleSnapshot<int> s;
    std::size_t count = 99;
    int out[3] = {91, 92, 93};
    CHECK(s.read(nullptr, 0, count) == SnapshotResult::pending && count == 0);
    CHECK(s.read(nullptr, 1, count) == SnapshotResult::invalid && count == 0);
    s.record(0);
    s.record(7);
    s.record(8);
    s.record(7);
    CHECK(s.read(out, 3, count) == SnapshotResult::pending && out[0] == 91);
    s.finish(true);
    CHECK(s.read(nullptr, 0, count) == SnapshotResult::ready && count == 2);
    CHECK(s.read(out, 1, count) == SnapshotResult::insufficient &&
          count == 2 && out[0] == 91 && out[1] == 92);
    CHECK(s.read(out, 3, count) == SnapshotResult::ready &&
          count == 2 && out[0] == 7 && out[1] == 8 && out[2] == 93);
    s.record(9);
    s.finish(false);
    CHECK(s.read(nullptr, 0, count) == SnapshotResult::ready && count == 2);

    n2ml::ModuleSnapshot<int> empty;
    empty.finish(true);
    CHECK(empty.read(out, 0, count) == SnapshotResult::ready && count == 0);
    n2ml::ModuleSnapshot<int> failed;
    failed.record(1);
    failed.finish(false);
    out[0] = 91;
    CHECK(failed.read(out, 3, count) == SnapshotResult::failed &&
          count == 0 && out[0] == 91);

    n2ml::ModuleSnapshot<int> concurrent;
    std::atomic<bool> go{false};
    std::thread producer([&] {
        while (!go.load(std::memory_order_acquire)) std::this_thread::yield();
        concurrent.record(11);
        concurrent.record(12);
        concurrent.finish(true);
    });
    go.store(true, std::memory_order_release);
    SnapshotResult result;
    do {
        result = concurrent.read(out, 3, count);
    } while (result == SnapshotResult::pending);
    CHECK(result == SnapshotResult::ready && count == 2 && out[0] == 11 && out[1] == 12);
    producer.join();
    std::cout << "Module snapshot tests passed\n";
}
