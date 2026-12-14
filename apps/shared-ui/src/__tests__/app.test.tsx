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
});
