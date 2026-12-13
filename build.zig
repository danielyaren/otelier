const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const tracez_mod = b.addModule("tracez", .{
        .root_source_file = b.path("engines/tracez/src/root.zig"),
        .target = target,
    });

    const metricz_mod = b.addModule("metricz", .{
        .root_source_file = b.path("engines/metricz/src/root.zig"),
        .target = target,
    });

    const logz_mod = b.addModule("logz", .{
        .root_source_file = b.path("engines/logz/src/root.zig"),
        .target = target,
        .imports = &.{
            .{ .name = "tracez", .module = tracez_mod },
        },
    });

    const otelier_exe = b.addExecutable(.{
        .name = "otelier",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "logz", .module = logz_mod },
                .{ .name = "tracez", .module = tracez_mod },
                .{ .name = "metricz", .module = metricz_mod },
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
    const logz_mod_tests = b.addTest(.{ .root_module = logz_mod });
    const tracez_mod_tests = b.addTest(.{ .root_module = tracez_mod });
    const metricz_mod_tests = b.addTest(.{ .root_module = metricz_mod });
    const otelier_exe_tests = b.addTest(.{ .root_module = otelier_exe.root_module });

    test_step.dependOn(&b.addRunArtifact(logz_mod_tests).step);
    test_step.dependOn(&b.addRunArtifact(tracez_mod_tests).step);
    test_step.dependOn(&b.addRunArtifact(metricz_mod_tests).step);
    test_step.dependOn(&b.addRunArtifact(otelier_exe_tests).step);
}
