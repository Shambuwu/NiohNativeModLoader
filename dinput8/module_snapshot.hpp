#pragma once
#include <atomic>
#include <cstddef>
#include <vector>

namespace n2ml {

enum class SnapshotResult { ready, pending, failed, invalid, insufficient };

// One scan-thread producer. Readers may query concurrently, but the
// producer must not record or finish from multiple threads. Once published,
// the handle list is immutable and is never unloaded by this class.
template<class Handle>
class ModuleSnapshot {
public:
    void record(Handle handle) noexcept {
        if (!handle || recording_failed_ ||
            state_.load(std::memory_order_relaxed) != State::pending) return;
        for (const auto existing : handles_)
            if (existing == handle) return;
        try {
            handles_.push_back(handle);
        } catch (...) {
            // Snapshot allocation must never interrupt legacy mod loading.
            recording_failed_ = true;
        }
    }

    void finish(bool scan_succeeded) noexcept {
        if (state_.load(std::memory_order_relaxed) != State::pending) return;
        state_.store(scan_succeeded && !recording_failed_ ? State::ready : State::failed,
                     std::memory_order_release);
    }

    SnapshotResult read(Handle* output, std::size_t capacity,
                        std::size_t& count) const noexcept {
        count = 0;
        if (!output && capacity != 0) return SnapshotResult::invalid;
        const auto state = state_.load(std::memory_order_acquire);
        if (state == State::pending) return SnapshotResult::pending;
        if (state == State::failed) return SnapshotResult::failed;
        count = handles_.size();
        if (!output) return SnapshotResult::ready;
        if (capacity < count) return SnapshotResult::insufficient;
        for (std::size_t i = 0; i < count; ++i) output[i] = handles_[i];
        return SnapshotResult::ready;
    }

private:
    enum class State { pending, ready, failed };
    std::atomic<State> state_{State::pending};
    std::vector<Handle> handles_;
    bool recording_failed_{false};
};

} // namespace n2ml
