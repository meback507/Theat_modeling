import { render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";

describe("App scaffold (NFR-12)", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("renders the platform shell heading", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          error: {
            code: "unauthenticated",
            message: "Authentication required",
            details: [],
            request_id: "req-scaffold",
          },
        }),
        { status: 401, headers: { "Content-Type": "application/json" } },
      ),
    );
    render(<App />);
    expect(await screen.findByLabelText(/Email/i)).toBeInTheDocument();
    expect(
      screen.getByRole("heading", { name: /Threat Modeling Platform/i }),
    ).toBeInTheDocument();
  });
});

