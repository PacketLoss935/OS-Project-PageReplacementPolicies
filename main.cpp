#include <iostream>
#include <string>
#include <deque>
#include <vector>
#include <algorithm>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/errno.h>
#include <sys/user.h>
#include <linux/ptrace.h>

// access() returns True when the reference causes a page fault
class Policy {
public:
    int frames;
    Policy(int f) : frames(f) {}
    virtual bool access(unsigned long long page) = 0;
};

class FIFO : public Policy {
    std::deque<unsigned long long> pages;
public:
    FIFO(int f) : Policy(f) {}
    bool access(unsigned long long page) override {
        if (std::find(pages.begin(), pages.end(), page) != pages.end()) return false;
        if ((int) pages.size() == frames) pages.pop_front();   // evict oldest pagfe
        pages.push_back(page);
        return true;
    }
};

class LRU : public Policy {
    std::deque<unsigned long long> pages;
public:
    LRU(int f) : Policy(f) {}
    bool access(unsigned long long page) override {
        auto it = std::find(pages.begin(), pages.end(), page);
        if (it != pages.end()) {                 // hit: move to most-recnt end
            pages.erase(it);
            pages.push_back(page);
            return false;
        }
        if ((int) pages.size() == frames) pages.pop_front();   //evict least recent
        pages.push_back(page);
        return true;
    }
};

class Clock : public Policy {
    std::vector<unsigned long long> pages;   // frames, in a circle order
    std::vector<bool> ref;                    // reference bit/frame
    int hand = 0;
public:
    Clock(int f) : Policy(f) {}
    bool access(unsigned long long page) override {
        auto it = std::find(pages.begin(), pages.end(), page);
        if (it != pages.end()) {            // hit: set ref bit
            ref[it - pages.begin()] = true;
            return false;
        }
        if ((int) pages.size() < frames) {       // free frame
            pages.push_back(page);
            ref.push_back(true);
            return true;
        }
        while (ref[hand]) {        // second chance
            ref[hand] = false;
            hand = (hand + 1) % frames;
        }
        pages[hand] = page;      //replace
        ref[hand] = true;
        hand = (hand + 1) % frames;
        return true;
    }
};

class LFU : public Policy {
    std::vector<unsigned long long> pages;   //frames in arrival order
    std::vector<unsigned long> count;    // reference count/frame
public:
    LFU(int f) : Policy(f) {}
    bool access(unsigned long long page) override {
        auto it = std::find(pages.begin(), pages.end(), page);
        if (it != pages.end()) {         // hit: count reference
            count[it - pages.begin()]++;
            return false;
        }
        if ((int) pages.size() == frames) {    // evict least frequently used
            int victim = std::min_element(count.begin(), count.end()) - count.begin();
            pages.erase(pages.begin() + victim);
            count.erase(count.begin() + victim);
        }
        pages.push_back(page);
        count.push_back(1);
        return true;
    }
};

int main(int argc, char* argv[]) {
    std::string policy = "fifo";
    int max_pages = 10;
    bool verbose = false, quiet = false;
    int opt;
    // "+" stops at the first non-option
    while ((opt = getopt(argc, argv, "+p:n:vq")) != -1) {
        switch (opt) {
            case 'p': policy = optarg; break;
            case 'n': max_pages = std::stoi(optarg); break;
            case 'v': verbose = true; break;
            case 'q': quiet = true; break;
        }
    }

    pid_t ch_pid = fork();
    if (ch_pid == 0) {
        // Tell parent to trace this process
        ptrace(static_cast<__ptrace_request>(PTRACE_TRACEME), getpid(), nullptr, nullptr);
        raise(SIGSTOP); // stop myself so the parent can start tracing
        execvp(argv[optind], &argv[optind]);
    } else {
        user_regs_struct regs;
        Policy *pager;
        if (policy == "lru") pager = new LRU(max_pages);
        else if (policy == "clock") pager = new Clock(max_pages);
        else if (policy == "lfu") pager = new LFU(max_pages);
        else pager = new FIFO(max_pages);
        unsigned long mref = 0, pgfault = 0, last_page = 0;
        int status;
        // Wait for the child to stop before starting to trace its system calls
        wait(nullptr);
        ptrace((__ptrace_request) PTRACE_SETOPTIONS, ch_pid, nullptr, PTRACE_O_TRACESYSGOOD);
        // Start tracing at the (first) system call of the child process
        ptrace((__ptrace_request) PTRACE_SINGLESTEP, ch_pid, nullptr, nullptr);
        while(true) {
            wait(&status);
            if (WIFEXITED(status)) break;
            // Get information about the current system call
            ptrace((__ptrace_request) PTRACE_GETREGS, ch_pid, nullptr, &regs);
            unsigned long long page_num = regs.rip >> PAGE_SHIFT;
            bool new_page = page_num != last_page;
            last_page = page_num;
            mref++;
            if (pager->access(page_num)) {
                pgfault++;
                if (quiet) std::printf("Page Fault #%lu at %llx\n", pgfault, page_num);
            }
            if (!quiet && (verbose || new_page)) {
                std::printf("[%lu/%lu] At: %llx", mref, pgfault, regs.rip);
                if (new_page) std::printf("  Page: %llx", page_num);
                std::printf("\n");
            }
            // Continue tracing to the next system call of the child process
            ptrace((__ptrace_request) PTRACE_SINGLESTEP, ch_pid, nullptr, nullptr);
        }
        std::printf("\nPage Allocation: %d, RefCount: %lu, Page Faults: %lu (%.4f%%)\n",
                    max_pages, mref, pgfault, 100.0 * pgfault / mref);
    }
    return 0;
}
