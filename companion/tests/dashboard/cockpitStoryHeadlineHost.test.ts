// #3455: a story card's "time · host" line describes the headline event. A stage card used to show
// the earliest event's time above the most severe event's headline. All data synthetic.
import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

interface StoryApi {
  cockpitStoryHtml(story: unknown): string;
}

const api = () =>
  loadDashboardModule<StoryApi>("dashboard-cockpit-story.js", ["dashboard-escape.js", "dashboard-time.js"]);

function story(headline: unknown) {
  return {
    synthesizedAt: null,
    stages: [
      {
        tactic: "Discovery",
        firstSeenAt: "2026-07-30T09:00:00.000Z",
        host: "WKS-02",
        eventCount: 2,
        eventIds: ["first", "worst"],
        worstSeverity: "High",
        headline,
        finding: null,
      },
    ],
    missingStages: [],
  };
}

describe("story card time follows the headline (#3455)", () => {
  it("shows the headline event's time, not the stage's first-seen time", () => {
    const html = api().cockpitStoryHtml(
      story({ eventId: "worst", description: "pingcastle.exe", timestamp: "2026-07-30T09:40:00.000Z" }),
    );
    const when = /<div class="now-stage-when">(.*?)<\/div>/.exec(html)?.[1] ?? "";
    expect(when).toContain("09:40");
    expect(when).toContain("WKS-02");
    expect(when).not.toContain("09:00");
  });

  it("falls back to first-seen for an older server whose headline has no time", () => {
    const html = api().cockpitStoryHtml(story({ eventId: "worst", description: "pingcastle.exe" }));
    expect(/<div class="now-stage-when">(.*?)<\/div>/.exec(html)?.[1]).toContain("09:00");
  });
});
