import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { describe, expect, it } from "vitest";
import { DesignShowcasePage } from "../routes/DesignShowcasePage";

describe("Step F1 Design System Showcase (/design)", () => {
  it("passes automated axe-core accessibility checks on /design", async () => {
    const { container } = render(<DesignShowcasePage />);
    expect(
      screen.getByRole("heading", { name: /Design system & component gallery/i }),
    ).toBeInTheDocument();

    const results = await axe.run(container, {
      rules: {
        // jsdom lacks layout/paint engine for color-contrast canvas computation;
        // light/dark contrast tokens are verified explicitly in CSS & Chromium.
        "color-contrast": { enabled: false },
      },
    });
    expect(results.violations).toEqual([]);
  }, 15_000);

  it("renders loading, empty, error, and permission-denied states cleanly", () => {
    render(<DesignShowcasePage />);
    expect(screen.getByTestId("state-loading")).toBeInTheDocument();
    expect(screen.getByText(/No repositories connected yet/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Add a repository/i })).toBeInTheDocument();
    expect(
      screen.getByText(/Threat generation timed out\. Retry the stage or check run logs\./i),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Security Lead role is required to sign off risk acceptance/i),
    ).toBeInTheDocument();
  });

  it("supports keyboard navigation and selection on DataTable and CommandPalette", async () => {
    const user = userEvent.setup();
    render(<DesignShowcasePage />);

    // Keyboard navigation on DataTable: ArrowDown -> Space select -> Enter open inspector
    const firstRow = screen.getByTestId("table-row-0");
    firstRow.focus();
    await user.keyboard("{ArrowDown}");
    await waitFor(() => {
      expect(document.activeElement).toBe(screen.getByTestId("table-row-1"));
    });
    await user.keyboard(" ");
    expect(screen.getByText(/1 selected/i)).toBeInTheDocument();
    await user.keyboard("{Enter}");
    expect(screen.getByTestId("inspector-panel")).toHaveTextContent(/auth\/routes\.py/i);

    // Keyboard navigation on CommandPalette: Ctrl+K -> ArrowDown -> Enter -> runs command
    await user.keyboard("{Control>}k{/Control}");
    const palette = screen.getByRole("dialog", { name: /Command palette/i });
    expect(palette).toBeInTheDocument();
    await user.keyboard("{ArrowDown}{Enter}");
    expect(screen.queryByRole("dialog", { name: /Command palette/i })).not.toBeInTheDocument();
    expect(screen.getByText(/Executed command:/i)).toBeInTheDocument();

    // Open again and close via Escape
    await user.keyboard("{Control>}k{/Control}");
    expect(screen.getByRole("dialog", { name: /Command palette/i })).toBeInTheDocument();
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog", { name: /Command palette/i })).not.toBeInTheDocument();
  });

  it("enforces required reason in ConfirmDialog and exposes accessible ProvenanceGlyph labels", async () => {
    const user = userEvent.setup();
    render(<DesignShowcasePage />);

    // Unknown pattern and provenance glyphs expose accessible names
    expect(screen.getAllByLabelText(/Deterministic, high confidence/i).length).toBeGreaterThan(0);
    expect(screen.getAllByLabelText(/LLM, unknown/i).length).toBeGreaterThan(0);

    await user.click(screen.getByRole("button", { name: /Reject threat/i }));
    const confirmDialog = screen.getByRole("dialog", { name: /Reject threat/i });
    const confirmBtn = within(confirmDialog).getByRole("button", { name: /Confirm reject/i });
    expect(confirmBtn).toBeDisabled();

    await user.type(within(confirmDialog).getByLabelText(/Reason/i), "Compensating WAF verified");
    expect(confirmBtn).toBeEnabled();
    await user.click(confirmBtn);
    expect(screen.queryByRole("dialog", { name: /Reject threat/i })).not.toBeInTheDocument();
  });
});
