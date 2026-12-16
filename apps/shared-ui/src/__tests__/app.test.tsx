import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { App } from "../App";
import { DemoWebBridge } from "../bridge";

describe("Coval shared-ui App", () => {
  it("renders PQC identity and transitions across tabs and Tier 1/Tier 2", async () => {
    const bridge = new DemoWebBridge();
    render(<App bridge={bridge} />);

    await waitFor(() => {
      expect(screen.getByText(/Tier 1 · 无特权常驻/)).toBeInTheDocument();
    });
    expect(screen.getByText(/482 917/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /模拟插线热升级 Tier 2/ }));
    await waitFor(() => {
      expect(screen.getByText(/Tier 2 · USB\/Shell 增强已激活/)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: /手机通知中心/ }));
    const replyInput = await screen.findByLabelText("回复 林然");
    fireEvent.change(replyInput, { target: { value: "收到，马上发你" } });
    fireEvent.click(screen.getByRole("button", { name: "发送回复" }));

    await waitFor(() => {
      expect(screen.getByText(/已从 Windows 回复：收到，马上发你/)).toBeInTheDocument();
    });
  });

  it("supports Phase 2 Phone Drive VFS mount & conflict-safe write", async () => {
    const bridge = new DemoWebBridge();
    render(<App bridge={bridge} />);

    await waitFor(() => {
      expect(screen.getByRole("button", { name: /手机文件 \/ 盘符/ })).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: /手机文件 \/ 盘符/ }));
    await screen.findByText(/手机文件盘符挂载/);

    fireEvent.click(screen.getByRole("button", { name: /一键挂载/ }));
    await waitFor(() => {
      expect(screen.getByText(/已挂载 · 本地环回 WebDAV/)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: /📁 Documents/ }));
    await screen.findByRole("button", { name: /📄 phase2-notes.md/ });

    fireEvent.change(screen.getByLabelText("VFS 文件内容"), {
      target: { value: "Concurrent update" },
    });
    fireEvent.click(screen.getByRole("button", { name: "写入手机目录" }));

    await waitFor(() => {
      expect(screen.getByText(/已自动另存为冲突安全副本/)).toBeInTheDocument();
    });
  });

  it("supports Phase 2 OTP copy, contact search, SMS send, and call alert banner", async () => {
    const bridge = new DemoWebBridge();
    render(<App bridge={bridge} />);

    await waitFor(() => {
      expect(screen.getByRole("alert")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: "关闭来电提醒" }));
    await waitFor(() => {
      expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: /短信与来电/ }));
    await screen.findByText(/验证码一键提取/);

    fireEvent.click(screen.getByRole("button", { name: /一键复制验证码 849201/ }));
    await waitFor(() => {
      expect(screen.getByText(/已复制验证码 849201 到剪贴板/)).toBeInTheDocument();
    });

    fireEvent.change(screen.getByLabelText("搜索联系人"), { target: { value: "周屿" } });
    expect(screen.getByText("周屿")).toBeInTheDocument();
    expect(screen.queryByText("产品设计组")).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "发短信" }));
    fireEvent.change(screen.getByLabelText("短信正文"), { target: { value: "会议延期十分钟" } });
    fireEvent.click(screen.getByRole("button", { name: "发送短信" }));

    await waitFor(() => {
      expect(screen.getByText("会议延期十分钟")).toBeInTheDocument();
    });
  });

  it("supports Fluent NIC switching and theme toggle", async () => {
    const bridge = new DemoWebBridge();
    render(<App bridge={bridge} />);

    const nicSelect = await screen.findByLabelText("选择广播网卡");
    fireEvent.change(nicSelect, { target: { value: "192.168.1.105" } });
    await waitFor(() => {
      expect(screen.getByText(/coval:\/\/pair\/demo-preview-192\.168\.1\.105/)).toBeInTheDocument();
    });

    const themeBtn = screen.getByRole("button", { name: /主题：系统/ });
    fireEvent.click(themeBtn);
    expect(screen.getByRole("button", { name: /主题：浅色/ })).toBeInTheDocument();
  });
});
