import { act, fireEvent, render, screen } from "@testing-library/react";
import { useState } from "react";
import { describe, expect, it, vi } from "vitest";
import { Button, ChartFigure, Field, Input, Modal, Table, Tabs, Th, Tr, chartSummary } from "../../src/components/ui";

describe("accessibility of shared UI primitives", () => {
  it("summarises chart data as text and exposes the chart as one image", () => {
    expect(chartSummary("Cases by status", [])).toBe("Cases by status: no data.");
    expect(chartSummary("Cases by status", [["Active", 3], ["Closed", 1200]])).toBe("Cases by status. Active: 3, Closed: 1,200.");
    expect(chartSummary("Series", [["a", 1], ["b", 2], ["c", 3]], "", 2)).toBe("Series. a: 1, b: 2, and 1 more.");
    render(<ChartFigure summary="Cases by status. Active: 3.">chart</ChartFigure>);
    expect(screen.getByRole("img", { name: "Cases by status. Active: 3." })).toBeTruthy();
  });

  it("names icon-only buttons from their title", () => {
    render(
      <Button size="icon" title="Delete">
        x
      </Button>,
    );
    expect(screen.getByRole("button", { name: "Delete" })).toBeTruthy();
  });

  it("keeps a loading button focusable but ignores clicks", () => {
    const onClick = vi.fn();
    render(<Button loading onClick={onClick}>Verify all</Button>);
    const b = screen.getByRole("button", { name: "Verify all" });
    expect(b).not.toBeDisabled();
    expect(b).toHaveAttribute("aria-disabled", "true");
    expect(b).toHaveAttribute("aria-busy", "true");
    b.focus();
    fireEvent.click(b);
    expect(onClick).not.toHaveBeenCalled();
    expect(document.activeElement).toBe(b);
  });

  it("wires field labels, hints and required state to the control", () => {
    render(
      <Field label="Title" required hint="Shown on the report cover">
        <Input />
      </Field>,
    );
    const input = screen.getByRole("textbox", { name: "Title" });
    expect(input.getAttribute("aria-required")).toBe("true");
    const hintId = input.getAttribute("aria-describedby")!;
    expect(document.getElementById(hintId)?.textContent).toBe("Shown on the report cover");
  });

  it("gives an empty table header a screen-reader label", () => {
    const { container } = render(
      <table>
        <thead>
          <tr>
            <Th>Name</Th>
            <Th />
          </tr>
        </thead>
      </table>,
    );
    const ths = container.querySelectorAll("th");
    expect(ths[0].getAttribute("scope")).toBe("col");
    expect(ths[1].textContent).toBe("Actions");
  });

  it("makes clickable rows focusable and operable with Enter and Space", () => {
    const onClick = vi.fn();
    render(
      <Table>
        <tbody>
          <Tr onClick={onClick}>
            <td>row</td>
          </Tr>
        </tbody>
      </Table>,
    );
    const row = screen.getByRole("row");
    expect(row.tabIndex).toBe(0);
    expect(row.hasAttribute("aria-label")).toBe(true);
    fireEvent.keyDown(row, { key: "Enter" });
    fireEvent.keyDown(row, { key: " " });
    expect(onClick).toHaveBeenCalledTimes(2);
  });

  it("moves between tabs with the arrow keys and keeps a single tab stop", () => {
    function Harness() {
      const [v, setV] = useState<"a" | "b" | "c">("a");
      return <Tabs value={v} onChange={setV} tabs={[{ id: "a", label: "A" }, { id: "b", label: "B" }, { id: "c", label: "C" }]} />;
    }
    render(<Harness />);
    const tabs = screen.getAllByRole("tab");
    expect(tabs.map((t) => t.tabIndex)).toEqual([0, -1, -1]);
    tabs[0].focus();
    fireEvent.keyDown(tabs[0], { key: "ArrowLeft" });
    expect(screen.getAllByRole("tab")[2].getAttribute("aria-selected")).toBe("true");
    expect(document.activeElement).toBe(screen.getAllByRole("tab")[2]);
    fireEvent.keyDown(document.activeElement!, { key: "Home" });
    expect(screen.getAllByRole("tab")[0].getAttribute("aria-selected")).toBe("true");
  });

  it("labels dialogs, moves focus inside, closes on Escape and restores focus", async () => {
    vi.useFakeTimers();
    function Harness() {
      const [open, setOpen] = useState(false);
      return (
        <>
          <button onClick={() => setOpen(true)}>Open</button>
          <Modal open={open} onClose={() => setOpen(false)} title="Edit case" description="Change details">
            <input aria-label="Title" />
          </Modal>
        </>
      );
    }
    render(<Harness />);
    const opener = screen.getByRole("button", { name: "Open" });
    opener.focus();
    fireEvent.click(opener);
    await act(async () => {
      vi.runAllTimers();
    });
    const dialog = screen.getByRole("dialog", { name: "Edit case" });
    expect(dialog.getAttribute("aria-modal")).toBe("true");
    expect(dialog.getAttribute("aria-describedby")).toBeTruthy();
    // Initial focus goes to the first field, not the header close button.
    expect(document.activeElement).toBe(screen.getByRole("textbox", { name: "Title" }));
    fireEvent.keyDown(document.activeElement!, { key: "Escape" });
    await act(async () => {
      vi.runAllTimers();
    });
    expect(document.activeElement).toBe(opener);
    vi.useRealTimers();
  });
});
