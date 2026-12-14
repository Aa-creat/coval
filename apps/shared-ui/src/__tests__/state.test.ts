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
});
