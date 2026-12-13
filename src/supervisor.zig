const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;

pub const Supervisor = struct {
    io: Io,
    argv: ?[]const []const u8 = null,
    environ_map: ?*const std.process.Environ.Map = null,
    mu: Io.Mutex = .init,
    child: ?std.process.Child = null,
    child_pid: ?std.posix.pid_t = null,
    waiter: ?std.Thread = null,

    pub fn init(
        io: Io,
        argv: ?[]const []const u8,
        environ_map: ?*const std.process.Environ.Map,
    ) Supervisor {
        return .{
            .io = io,
            .argv = if (argv) |a| (if (a.len > 0) a else null) else null,
            .environ_map = environ_map,
        };
    }

    pub fn isSupervised(self: *const Supervisor) bool {
        return self.argv != null;
    }

    pub fn start(self: *Supervisor) !void {
        const argv = self.argv orelse return;
        if (argv.len == 0) return;

        const child = try std.process.spawn(self.io, .{
            .argv = argv,
            .environ_map = self.environ_map,
            .stdout = .inherit,
            .stderr = .inherit,
        });

        self.mu.lockUncancelable(self.io);
        self.child = child;
        self.child_pid = child.id;
        self.mu.unlock(self.io);

        self.waiter = try std.Thread.spawn(.{}, waitLoop, .{self});
    }

    fn waitLoop(self: *Supervisor) void {
        self.mu.lockUncancelable(self.io);
        var child_opt = self.child;
        self.mu.unlock(self.io);

        if (child_opt) |*c| {
            _ = c.wait(self.io) catch {};
        }

        self.mu.lockUncancelable(self.io);
        self.child = null;
        self.child_pid = null;
        self.mu.unlock(self.io);
    }

    pub fn stop(self: *Supervisor) void {
        if (builtin.os.tag == .macos or builtin.os.tag == .linux) {
            self.mu.lockUncancelable(self.io);
            const pid_opt = self.child_pid;
            self.mu.unlock(self.io);

            if (pid_opt) |pid| {
                std.posix.kill(pid, std.posix.SIG.TERM) catch {};
                // Wait up to ~2s for graceful exit, then escalate to SIGKILL.
                var ticks: usize = 0;
                while (ticks < 20) : (ticks += 1) {
                    self.mu.lockUncancelable(self.io);
                    const still_alive = self.child_pid != null;
                    self.mu.unlock(self.io);
                    if (!still_alive) break;
                    self.io.sleep(.fromMilliseconds(100), .awake) catch break;
                }
                self.mu.lockUncancelable(self.io);
                const remaining_pid = self.child_pid;
                self.mu.unlock(self.io);
                if (remaining_pid) |rpid| {
                    std.posix.kill(rpid, std.posix.SIG.KILL) catch {};
                }
            }
        }
        if (self.waiter) |t| {
            t.join();
            self.waiter = null;
        }
    }
};
