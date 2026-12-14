import { describe, expect, it } from "vitest";
import { DemoWebBridge } from "../bridge";

describe("DemoWebBridge state transitions", () => {
  it("toggles Tier 1 and Tier 2 capabilities without dropping Tier 1 features", async () => {
    const bridge = new DemoWebBridge();
    const initial = await bridge.getSnapshot();
    expect(initial.capabilities.tier).toBe("TIER_1_UNPRIVILEGED");
    expect(initial.capabilities.clipboardBgRead).toBe(false);
    expect(initial.capabilities.shareHub).toBe(true);

    const upgraded = await bridge.simulateTierToggle("TIER_2_PRIVILEGED_AGENT");
    expect(upgraded.capabilities.tier).toBe("TIER_2_PRIVILEGED_AGENT");
    expect(upgraded.capabilities.clipboardBgRead).toBe(true);
    expect(upgraded.capabilities.screenMode).toBe("SCREEN_SHELL_VIRTUAL_DISPLAY");

    const degraded = await bridge.simulateTierToggle("TIER_1_UNPRIVILEGED");
    expect(degraded.capabilities.tier).toBe("TIER_1_UNPRIVILEGED");
    expect(degraded.capabilities.notifications).toBe(true);
    expect(degraded.capabilities.webcam).toBe(true);
  });

  it("stages Share Hub text and records inline notification replies", async () => {
    const bridge = new DemoWebBridge();
    const afterHub = await bridge.stageShareHubText("note.txt", "Hello Coval");
    expect(afterHub.shareHub[0].name).toBe("note.txt");

    const afterReply = await bridge.replyNotification("notif-wechat-1", "马上到");
    const target = afterReply.notifications.find((n) => n.key === "notif-wechat-1");
    expect(target?.repliedText).toBe("马上到");
  });

  it("supports Phase 2 VFS listing, conflict-safe writes, and loopback WebDAV fallback mount", async () => {
    const bridge = new DemoWebBridge();
    const rootEntries = await bridge.vfsListDir("");
    expect(rootEntries.some((e) => e.name === "Documents" && e.isDir)).toBe(true);

    const conflictWrite = await bridge.vfsWriteText(
      "Documents/phase2-notes.md",
      "updated content",
      null,
      "rename",
    );
    expect(conflictWrite.conflictRenamed).toBe(true);
    expect(conflictWrite.resolvedPath).toBe("Documents/phase2-notes (conflict 1).md");

    const mounted = await bridge.vfsToggleMount(true);
    expect(mounted.vfsMount.active).toBe(true);
    expect(mounted.vfsMount.backend).toBe("loopback_web_dav");
    expect(mounted.vfsMount.webdavUrl).toContain("http://127.0.0.1:");
  });

  it("copies OTP codes to clipboard, sends SMS, and dismisses incoming call alerts", async () => {
    const bridge = new DemoWebBridge();
    const afterOtp = await bridge.copyOtpCode("849201");
    expect(afterOtp.clipboard[0].text).toBe("849201");
    expect(afterOtp.clipboard[0].source).toBe("验证码一键提取");

    const afterSms = await bridge.sendSms("+8613800138000", "好的，马上看");
    expect(afterSms.smsMessages[0].body).toBe("好的，马上看");
    expect(afterSms.smsMessages[0].contactName).toBe("林然");

    const afterDismiss = await bridge.dismissCallAlert("call-1");
    expect(afterDismiss.activeCall).toBeNull();
  });
});
