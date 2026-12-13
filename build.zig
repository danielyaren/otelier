const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const common_mod = b.addModule("common", .{
        .root_source_file = b.path("engines/common/src/root.zig"),
        .target = target,
    });

    const traces_mod = b.addModule("traces", .{
        .root_source_file = b.path("engines/traces/src/root.zig"),
        .target = target,
        .imports = &.{
            .{ .name = "common", .module = common_mod },
        },
    });

    const metrics_mod = b.addModule("metrics", .{
        .root_source_file = b.path("engines/metrics/src/root.zig"),
        .target = target,
        .imports = &.{
            .{ .name = "common", .module = common_mod },
        },
    });

    const logs_mod = b.addModule("logs", .{
        .root_source_file = b.path("engines/logs/src/root.zig"),
        .target = target,
        .imports = &.{
            .{ .name = "common", .module = common_mod },
        },
    });

    const otelier_exe = b.addExecutable(.{
        .name = "otelier",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "common", .module = common_mod },
                .{ .name = "logs", .module = logs_mod },
                .{ .name = "traces", .module = traces_mod },
                .{ .name = "metrics", .module = metrics_mod },
            },
        }),
    });
    b.installArtifact(otelier_exe);

    const run_step = b.step("run", "Run otelier");
    const run_cmd = b.addRunArtifact(otelier_exe);
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();
    run_step.dependOn(&run_cmd.step);

    const test_step = b.step("test", "Run all unit tests");
    const common_mod_tests = b.addTest(.{ .root_module = common_mod });
    const logs_mod_tests = b.addTest(.{ .root_module = logs_mod });
    const traces_mod_tests = b.addTest(.{ .root_module = traces_mod });
    const metrics_mod_tests = b.addTest(.{ .root_module = metrics_mod });
    const otelier_exe_tests = b.addTest(.{ .root_module = otelier_exe.root_module });

    test_step.dependOn(&b.addRunArtifact(common_mod_tests).step);
    test_step.dependOn(&b.addRunArtifact(logs_mod_tests).step);
    test_step.dependOn(&b.addRunArtifact(traces_mod_tests).step);
    test_step.dependOn(&b.addRunArtifact(metrics_mod_tests).step);
    test_step.dependOn(&b.addRunArtifact(otelier_exe_tests).step);
}
