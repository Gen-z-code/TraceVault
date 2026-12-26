import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { SafeMarkdown } from "../../src/components/SafeMarkdown";

describe("SafeMarkdown (notes renderer)", () => {
  it("renders Markdown structure", () => {
    const { container } = render(<SafeMarkdown text={"# Title\n\n- [x] done\n- [ ] todo\n\n| a | b |\n|---|---|\n| 1 | 2 |"} />);
    expect(container.querySelector("h1")?.textContent).toBe("Title");
    expect(container.querySelectorAll('input[type="checkbox"]').length).toBe(2);
    expect(container.querySelector("table")).not.toBeNull();
  });

  it("does not render raw HTML or scripts", () => {
    const { container } = render(<SafeMarkdown text={'Hello <script>alert(1)</script><img src=x onerror="alert(2)"><iframe src="https://example.com"></iframe>'} />);
    expect(container.querySelector("script")).toBeNull();
    expect(container.querySelector("iframe")).toBeNull();
    expect(container.querySelector("img")).toBeNull();
    expect(container.innerHTML).not.toContain("onerror");
  });

  it("makes links inert (no anchor, no navigation)", () => {
    const { container } = render(<SafeMarkdown text={"[portal](http://pay.malware-c2.test/x) and <http://203.0.113.80/login>"} />);
    expect(container.querySelector("a")).toBeNull();
    expect(container.textContent).toContain("portal");
  });

  it("never loads images, including remote ones", () => {
    const { container } = render(<SafeMarkdown text={"![tracking pixel](https://tracker.example/p.gif)"} />);
    expect(container.querySelector("img")).toBeNull();
    expect(container.textContent).toContain("image not loaded");
  });

  it("neutralizes javascript: URLs", () => {
    const { container } = render(<SafeMarkdown text={"[click](javascript:alert(1))"} />);
    expect(container.querySelector("a")).toBeNull();
    expect(container.innerHTML).not.toContain("href");
  });
});
