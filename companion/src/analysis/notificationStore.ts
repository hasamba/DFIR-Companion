import { readFile, mkdir } from "node:fs/promises";
import { existsSync } from "node:fs";
import { dirname } from "node:path";
import { randomUUID } from "node:crypto";
import { z } from "zod";
import { atomicWrite } from "../storage/atomicWrite.js";
import { restrictToOwner } from "../storage/restrictToOwner.js";
import { StateLock } from "./stateLock.js";
import {
  NOTIFICATION_CHANNEL_TYPES,
  SEVERITIES,
  applyChannelPatch,
  type ChannelDraft,
  type NotificationChannel,
  type NotificationEventKind,
} from "./notifications.js";

// Persists the notification channel list. GLOBAL (shared across cases, like IocWhitelistStore /
// TemplateStore / ArtifactBundleStore): Slack/Teams webhooks and the SMTP relay are
// environment-level infrastructure reused across investigations. A single JSON file in its own
// subdir next to `cases/` (a subdir, not a loose sibling, so it stays creatable when
// DFIR_CASES_ROOT is a drive-root child like C:\cases — Windows forbids files in a drive root).
//
// Secrets (webhook URLs, SMTP passwords) live in this file; the GET route redacts them before they
// reach the browser. The list starts empty — notifications are opt-in (OPSEC).

const smtpSchema = z.object({
  host: z.string().catch(""),
  port: z.number().catch(587),
  secure: z.boolean().catch(false),
  username: z.string().optional(),
  password: z.string().optional(),
  from: z.string().catch(""),
  to: z.array(z.string()).catch([]),
  rejectUnauthorized: z.boolean().optional(),
});

const telegramSchema = z.object({
  botToken: z.string().catch(""),
  chatId: z.string().catch(""),
});

// NOTE the asymmetry on `mention` vs defaultEvents() in notifications.ts, which is deliberate:
// a channel created NOW defaults mention ON (the analyst sees the checkbox ticked and opts in),
// but a channel PERSISTED WITHOUT the key predates #88, so its owner never opted in to anything.
// Defaulting those to true would silently start pushing comment text to an already-configured
// Slack/Telegram/email destination on upgrade — the same reason `milestone` defaults off.
const eventsSchema = z.object({
  critical_finding: z.boolean().catch(true),
  playbook_update: z.boolean().catch(true),
  milestone: z.boolean().catch(false),
  mention: z.boolean().catch(false),
  // #2978: ON for a channel saved before imports had a toggle. Unlike `mention` this was asked for —
  // the analyst wanted import results on the channels they already have — and it carries the same
  // class of case content (source name, counts) those channels already receive for findings.
  import: z.boolean().catch(true),
});

const channelSchema = z.object({
  id: z.string(),
  type: z.enum(NOTIFICATION_CHANNEL_TYPES),
  name: z.string().catch(""),
  enabled: z.boolean().catch(false),
  minSeverity: z.enum(SEVERITIES).catch("High"),
  events: eventsSchema.catch({
    critical_finding: true,
    playbook_update: true,
    milestone: false,
    mention: false,
    import: true,
  } as Record<NotificationEventKind, boolean>),
  webhookUrl: z.string().optional(),
  smtp: smtpSchema.optional(),
  telegram: telegramSchema.optional(),
  createdAt: z.string().catch(""),
  updatedAt: z.string().catch(""),
});

export class NotificationConfigStore {
  // Serializes the load->modify->save section (#682). atomicWrite stops a TORN file, not a LOST one:
  // adding a channel while another request disables one dropped whichever save landed first. On this
  // file that costs more than a lost record — a channel the analyst turned OFF comes back ON, and
  // keeps pushing case detail to an external destination. The store is GLOBAL, so the lock is keyed
  // by the file path rather than a case id.
  private readonly lock = new StateLock();

  constructor(private readonly file: string) {
    // Once, not per load(): a config.json written before #3849 stays 0644 until saved again (#3856).
    restrictToOwner(file);
  }

  async load(): Promise<NotificationChannel[]> {
    try {
      const raw = JSON.parse(await readFile(this.file, "utf8")) as unknown;
      if (!Array.isArray(raw)) return [];
      // Re-validate on read so a hand-edited file can't inject a malformed channel into dispatch.
      return raw
        .map((c) => {
          const parsed = channelSchema.safeParse(c);
          return parsed.success ? parsed.data : null;
        })
        .filter((c): c is NotificationChannel => c !== null);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
      throw err;
    }
  }

  private async persist(channels: NotificationChannel[]): Promise<void> {
    const dir = dirname(this.file);
    if (dir && !existsSync(dir)) await mkdir(dir, { recursive: true });
    // Owner-only: the file holds webhook URLs, SMTP passwords and bot tokens in plaintext (#3849, as #3358).
    await atomicWrite(this.file, JSON.stringify(channels, null, 2), { mode: 0o600 });
  }

  async get(id: string): Promise<NotificationChannel | null> {
    return (await this.load()).find((c) => c.id === id) ?? null;
  }

  // Create a channel from a validated draft (server-assigned id + timestamps).
  add(draft: ChannelDraft, at: string = new Date().toISOString()): Promise<NotificationChannel> {
    return this.lock.runExclusive(this.file, async () => {
      const channels = await this.load();
      const base: NotificationChannel = {
        id: randomUUID(),
        type: draft.type,
        name: draft.name,
        enabled: draft.enabled,
        minSeverity: draft.minSeverity,
        events: draft.events,
        createdAt: at,
        updatedAt: at,
      };
      const channel = applyChannelPatch(base, draft, at);
      await this.persist([...channels, channel]);
      return channel;
    });
  }

  // Update a channel, preserving secrets the edit left blank (applyChannelPatch). Returns null when
  // the id is unknown.
  update(
    id: string,
    draft: ChannelDraft,
    at: string = new Date().toISOString(),
  ): Promise<NotificationChannel | null> {
    return this.lock.runExclusive(this.file, async () => {
      const channels = await this.load();
      const idx = channels.findIndex((c) => c.id === id);
      if (idx === -1) return null;
      const next = applyChannelPatch(channels[idx], draft, at);
      const updated = channels.map((c, i) => (i === idx ? next : c));
      await this.persist(updated);
      return next;
    });
  }

  remove(id: string): Promise<boolean> {
    return this.lock.runExclusive(this.file, async () => {
      const channels = await this.load();
      const next = channels.filter((c) => c.id !== id);
      if (next.length === channels.length) return false;
      await this.persist(next);
      return true;
    });
  }
}
