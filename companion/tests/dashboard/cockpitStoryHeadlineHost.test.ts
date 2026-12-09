// #3455: a story card's "time · host" line describes the headline event. A stage card used to show
// the earliest event's time above the most severe event's headline. All data synthetic.
import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

interface StoryApi {
  cockpitStoryHtml(story: unknown): string;
  cockpitStoryCopy(el: null): Promise<void>;
  lastCockpit: unknown;
}

let copied = "";
const api = () =>
  loadDashboardModule<StoryApi>("dashboard-cockpit-story.js", ["dashboard-escape.js", "dashboard-time.js"], {
    lastCockpit: null,
    setTimeout: () => 0,
    navigator: {
      clipboard: {
        writeText: async (t: string) => {
          copied = t;
        },
      },
    },
  });
const when = (html: string) => /<div class="now-stage-when">(.*?)<\/div>/.exec(html)?.[1] ?? "";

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

  it("says the time is unknown for an undated headline instead of borrowing first-seen", () => {
    const html = api().cockpitStoryHtml(
      story({ eventId: "worst", description: "pingcastle.exe", timestamp: "" }),
    );
    expect(when(html)).toContain("—");
    expect(when(html)).not.toContain("09:00");
  });

  it("copies the headline event's time with its host in the brief", async () => {
    const a = api();
    a.lastCockpit = {
      caseId: "c1",
      story: story({
        eventId: "worst",
        description: "pingcastle.exe",
        timestamp: "2026-07-30T09:40:00.000Z",
      }),
    };
    await a.cockpitStoryCopy(null);
    expect(copied).toContain("2026-07-30 09:40 UTC · WKS-02");
    expect(copied).not.toContain("09:00 UTC · WKS-02");
  });
});

describe("story says what it left out of scope (#3469)", () => {
  it("shows the left-out line on the panel and in the brief", async () => {
    const a = api();
    const s = { ...story(null), outOfScopeLeftOut: { events: 312, hosts: 1 } };
    expect(a.cockpitStoryHtml(s)).toContain('<div class="now-story-oos" title="Hosts marked out of scope');
    expect(a.cockpitStoryHtml(s)).toContain(">312 events from 1 out-of-scope host left out</div>");
    a.lastCockpit = { caseId: "c1", story: s };
    await a.cockpitStoryCopy(null);
    expect(copied).toContain("312 events from 1 out-of-scope host left out");
  });

  it("shows nothing when nothing was left out, or from an older server", () => {
    expect(api().cockpitStoryHtml(story(null))).not.toContain("now-story-oos");
  });
});
