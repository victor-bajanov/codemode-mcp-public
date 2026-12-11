/**
 * Test support (card D fix round): a stateful `Target.*` model on a
 * `FakeCdpChannel`. `Target.getTargets` answers the current list,
 * `Target.closeTarget` removes a target (unless it is listed as unclosable),
 * `Target.createTarget` adds a fresh `about:blank` page `NEW-<n>`. Every send
 * is still recorded by the channel, and a scripted error (`channel.reply`
 * with `error`, or `hang`) still wins. Dummy values only.
 */
import type { FakeCdpChannel } from "../cdp/channel";

export interface FakeTarget {
  targetId: string;
  type: string;
  url?: string;
  /** A frame or worker that goes when this target is closed. */
  parentId?: string;
}

export interface TargetModel {
  /** The live list (mutable: tests may add a target mid-run). */
  readonly targets: FakeTarget[];
  /** Ids a close does not remove (a worker that will not stop). */
  readonly unclosable: Set<string>;
  /** When set, the next `Target.getTargets` answers exactly this (then it is cleared). */
  nextAnswer?: unknown;
  /** Ids whose `Target.closeTarget` is rejected (and which stay). */
  readonly rejectClose: Set<string>;
  /** URL of pages `Target.createTarget` makes (default `about:blank`). */
  createUrl?: string;
  /** When true, `Target.createTarget` answers without a `targetId`. */
  createNoId?: boolean;
  /** When set, a `Target.getTargets` answers only once this resolves; the
   *  list it answers is the one at the time the request was sent. */
  gate?: Promise<void> | undefined;
}

export function withTargets(channel: FakeCdpChannel, initial: FakeTarget[], unclosable: string[] = []): TargetModel {
  const model: TargetModel = { targets: initial.map((t) => ({ ...t })), unclosable: new Set(unclosable), rejectClose: new Set() };
  let created = 0;
  const original = channel.send.bind(channel);
  channel.send = async (method: string, params?: object, sessionId?: string): Promise<unknown> => {
    // A listing answers the list as it was when the request was sent.
    const snapshot = method === "Target.getTargets" ? model.targets.map((t) => ({ ...t })) : [];
    const gate = method === "Target.getTargets" ? model.gate : undefined;
    const scripted = original(method, params, sessionId);
    scripted.catch(() => {}); // handled below, after the gate
    if (gate !== undefined) await gate;
    await scripted;
    const p = (params ?? {}) as { targetId?: unknown };
    if (method === "Target.getTargets") {
      if (model.nextAnswer !== undefined) {
        const a = model.nextAnswer;
        model.nextAnswer = undefined;
        return a;
      }
      return { targetInfos: snapshot };
    }
    if (method === "Target.closeTarget") {
      if (typeof p.targetId === "string" && model.rejectClose.has(p.targetId)) throw new Error("close rejected");
      if (typeof p.targetId === "string" && !model.unclosable.has(p.targetId)) {
        const gone = new Set([p.targetId]);
        // Children (frames, workers) go with their parent.
        for (let grew = true; grew; ) {
          grew = false;
          for (const t of model.targets) {
            if (t.parentId !== undefined && gone.has(t.parentId) && !gone.has(t.targetId)) {
              gone.add(t.targetId);
              grew = true;
            }
          }
        }
        for (let i = model.targets.length - 1; i >= 0; i--) if (gone.has(model.targets[i]!.targetId)) model.targets.splice(i, 1);
      }
      return { success: true };
    }
    if (method === "Target.createTarget") {
      if (model.createNoId === true) return {};
      const targetId = `NEW-${++created}`;
      model.targets.push({ targetId, type: "page", url: model.createUrl ?? "about:blank" });
      return { targetId };
    }
    return scripted;
  };
  return model;
}
