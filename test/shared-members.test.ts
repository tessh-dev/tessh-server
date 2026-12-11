import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { env } from "./harness.ts";
import { call, registerUser, uuid } from "./helpers.ts";

type Json = any;
type User = { token: string; userId: string };

const SIG = "A".repeat(86);
const token = () => Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url");
const hashOf = (t: string) => createHash("sha256").update(Buffer.from(t, "base64url")).digest("hex");
const item = () => ({ id: uuid(), deleted: false, blob: "QUJD" });

let counter = 0;
async function user(): Promise<User> {
  const u = await registerUser(`sm-${++counter}@x.com`);
  await env.DB.prepare("UPDATE users SET sharing_public_key = ?, sharing_key_sig = ? WHERE id = ?").bind('{"p256":"x","v":1}', SIG, u.userId).run();
  return u;
}

const pullVaults = async (u: User, query: string): Promise<Json> => ((await (await call("GET", `/v1/sync?since=0&vaults=${query}`, undefined, u.token)).json()) as Json).shared;
const memberRows = async (vault: string): Promise<Json[]> =>
  (await env.DB.prepare("SELECT id, user_id, role FROM shared_members WHERE vault_id = ?").bind(vault).all<Json>()).results;

async function makeVault(owner: User): Promise<string> {
  const id = uuid();
  expect((await call("POST", "/v1/shared/vaults", { id }, owner.token)).status).toBe(201);
  return id;
}

async function invite(owner: User, vault: string, role: "edit" | "view" = "edit", keyVersion = 1): Promise<{ id: string; token: string; res: Response }> {
  const id = uuid();
  const t = token();
  const res = await call("POST", `/v1/shared/vaults/${vault}/invites`, { id, role, redeemHash: hashOf(t), previewBlob: "QUJD", keyBlob: "QUJD", keyVersion, inviteSig: SIG }, owner.token);
  return { id, token: t, res };
}

const redeemBody = (t: string, memberId = uuid()) => ({ redeemToken: t, memberId, joinRecord: "QUJD" });

/** A member added through the routes: returns the member id. */
async function join(owner: User, vault: string, who: User, role: "edit" | "view"): Promise<string> {
  const inv = await invite(owner, vault, role);
  const res = await call("POST", `/v1/shared/invites/${inv.id}/redeem`, redeemBody(inv.token), who.token);
  expect(res.status).toBe(201);
  return ((await res.json()) as Json).memberId;
}

/** Inserts member rows straight into the database, for the limit cases. */
async function seedMembers(vault: string, n: number): Promise<void> {
  for (let i = 0; i < n; i++) {
    await env.DB.prepare("INSERT INTO shared_members (id, vault_id, user_id, role, created_at) VALUES (?, ?, ?, 'view', ?)")
      .bind(uuid(), vault, uuid(), new Date().toISOString())
      .run();
  }
}

async function ownerMemberId(vault: string, u: User): Promise<string> {
  return (await env.DB.prepare("SELECT id FROM shared_members WHERE vault_id = ? AND user_id = ?").bind(vault, u.userId).first<Json>())!.id;
}

describe("shared members: roles", () => {
  it("refusesWhatTheRoleMayNotDo", async () => {
    const owner = await user(), editor = await user(), viewer = await user(), stranger = await user();
    const v = await makeVault(owner);
    const eId = await join(owner, v, editor, "edit");
    const vId = await join(owner, v, viewer, "view");
    const push = async (u: User, items: unknown[]) =>
      (await (await call("POST", "/v1/sync", { items: [], shared: [{ vault: v, keyVersion: 1, items }] }, u.token)).json() as Json).shared[0];
    expect((await push(viewer, [item()])).error).toBe("forbidden");
    expect((await push(editor, [item()])).cursor).toBe(1);
    expect((await push(editor, [{ id: v, deleted: false, blob: "QUJD" }])).error).toBe("forbidden");
    const { rosterItemId } = await import("../src/shared-vaults.ts");
    expect((await push(editor, [{ id: await rosterItemId(v), deleted: false, blob: "QUJD" }])).error).toBe("forbidden");
    expect((await push(owner, [{ id: v, deleted: false, blob: "QUJD" }])).cursor).toBe(2);

    const t = token();
    const body = { id: uuid(), role: "view", redeemHash: hashOf(t), previewBlob: "QUJD", keyBlob: "QUJD", keyVersion: 1, inviteSig: SIG };
    for (const u of [editor, viewer]) {
      expect((await call("POST", `/v1/shared/vaults/${v}/invites`, body, u.token)).status).toBe(403);
      expect((await call("PUT", `/v1/shared/vaults/${v}/members/${vId}`, { role: "edit" }, u.token)).status).toBe(403);
      expect((await call("DELETE", `/v1/shared/vaults/${v}/members/${vId}`, undefined, editor.token)).status).toBe(403);
      expect((await call("POST", `/v1/shared/vaults/${v}/rekey`, { fromVersion: 1, toVersion: 2, wraps: [{ memberId: eId, wrappedKey: "{}" }] }, u.token)).status).toBe(403);
    }
    // A viewer may leave, and then is a stranger.
    expect((await call("DELETE", `/v1/shared/vaults/${v}/members/${vId}`, undefined, viewer.token)).status).toBe(204);
    // A stranger is told nothing: the same 404 as a missing vault.
    const missing = await call("POST", `/v1/shared/vaults/${uuid()}/invites`, body, stranger.token);
    const notMine = await call("POST", `/v1/shared/vaults/${v}/invites`, body, stranger.token);
    expect(missing.status).toBe(404);
    expect(notMine.status).toBe(404);
    expect(await notMine.text()).toBe(await missing.text());
  });

  it("homeMember_cannotBeRemovedDemotedOrLeave", async () => {
    const owner = await user(), second = await user();
    const v = await makeVault(owner);
    const home = await ownerMemberId(v, owner);
    const sId = await join(owner, v, second, "edit");
    await call("PUT", `/v1/shared/vaults/${v}/members/${sId}`, { role: "owner" }, owner.token);
    const demote = await call("PUT", `/v1/shared/vaults/${v}/members/${home}`, { role: "edit" }, second.token);
    expect([demote.status, ((await demote.json()) as Json).error]).toEqual([403, "home_owner"]);
    const remove = await call("DELETE", `/v1/shared/vaults/${v}/members/${home}`, undefined, second.token);
    expect([remove.status, ((await remove.json()) as Json).error]).toEqual([403, "home_owner"]);
    const leave = await call("DELETE", `/v1/shared/vaults/${v}/members/${home}`, undefined, owner.token);
    expect([leave.status, ((await leave.json()) as Json).error]).toEqual([403, "home_owner"]);
  });
});

describe("shared members: redeem", () => {
  it("twoParallelRedeems_exactlyOneWins", async () => {
    const owner = await user(), a = await user(), b = await user();
    const v = await makeVault(owner);
    const inv = await invite(owner, v);
    expect(inv.res.status).toBe(201);
    const [x, y] = await Promise.all([
      call("POST", `/v1/shared/invites/${inv.id}/redeem`, redeemBody(inv.token), a.token),
      call("POST", `/v1/shared/invites/${inv.id}/redeem`, redeemBody(inv.token), b.token),
    ]);
    expect([x.status, y.status].sort()).toEqual([201, 404]);
    expect((await memberRows(v)).length).toBe(2);
    expect((await env.DB.prepare("SELECT COUNT(*) AS n FROM shared_invites WHERE id = ?").bind(inv.id).first<Json>()).n).toBe(0);
    const win = x.status === 201 ? x : y;
    expect(Object.keys(await win.json() as Json)).toEqual(["vault", "memberId", "role", "keyVersion"]);
  });

  it("wrongUsedCancelledExpiredAndUnknown_areTheSame404", async () => {
    const owner = await user(), joiner = await user(), prober = await user();
    const v = await makeVault(owner);
    const wrong = await invite(owner, v);
    const used = await invite(owner, v);
    const cancelled = await invite(owner, v);
    const expired = await invite(owner, v);
    expect((await call("POST", `/v1/shared/invites/${used.id}/redeem`, redeemBody(used.token), joiner.token)).status).toBe(201);
    expect((await call("DELETE", `/v1/shared/invites/${cancelled.id}`, undefined, owner.token)).status).toBe(204);
    await env.DB.prepare("UPDATE shared_invites SET expires_at = ? WHERE id = ?").bind("2020-01-01T00:00:00.000Z", expired.id).run();
    const answers = [
      await call("POST", `/v1/shared/invites/${wrong.id}/redeem`, redeemBody(token()), prober.token),
      await call("POST", `/v1/shared/invites/${used.id}/redeem`, redeemBody(used.token), prober.token),
      await call("POST", `/v1/shared/invites/${cancelled.id}/redeem`, redeemBody(cancelled.token), prober.token),
      await call("POST", `/v1/shared/invites/${expired.id}/redeem`, redeemBody(expired.token), prober.token),
      await call("POST", `/v1/shared/invites/${uuid()}/redeem`, redeemBody(token()), prober.token),
    ];
    const texts = await Promise.all(answers.map(async (r) => `${r.status} ${await r.text()}`));
    expect(texts[0]).toContain('"not_available"');
    expect(texts[0].startsWith("404 ")).toBe(true);
    expect(new Set(texts).size).toBe(1);
    const p = await call("POST", `/v1/shared/invites/${expired.id}/preview`, { redeemToken: expired.token }, prober.token);
    expect(`${p.status} ${await p.text()}`).toBe(texts[0]);
  });

  it("previewShowsTheInviteOnce_andRateLimitsAfterTen", async () => {
    const owner = await user(), joiner = await user(), prober = await user();
    const v = await makeVault(owner);
    const inv = await invite(owner, v, "view");
    const p = await call("POST", `/v1/shared/invites/${inv.id}/preview`, { redeemToken: inv.token }, joiner.token);
    expect(p.status).toBe(200);
    expect(await p.json()).toMatchObject({ vault: v, role: "view", keyVersion: 1, previewBlob: "QUJD", keyBlob: "QUJD" });
    for (let i = 0; i < 10; i++) {
      expect((await call("POST", `/v1/shared/invites/${inv.id}/preview`, { redeemToken: token() }, prober.token)).status).toBe(404);
    }
    const limited = await call("POST", `/v1/shared/invites/${inv.id}/preview`, { redeemToken: inv.token }, prober.token);
    expect([limited.status, ((await limited.json()) as Json).error]).toEqual([429, "rate_limited"]);
  });
});

describe("shared members: removal and key change", () => {
  it("removalMidSync_goneInvitesDeletedRekeyNeeded", async () => {
    const owner = await user(), b = await user();
    const v = await makeVault(owner);
    const bId = await join(owner, v, b, "edit");
    const open = await invite(owner, v);
    expect(((await pullVaults(b, `${v}:0:1`)).vaults as Json[]).length).toBe(1);
    expect((await call("DELETE", `/v1/shared/vaults/${v}/members/${bId}`, undefined, owner.token)).status).toBe(204);
    const gone = await pullVaults(b, `${v}:0:1`);
    expect(gone).toEqual({ vaults: [], gone: [v] });
    expect((await env.DB.prepare("SELECT COUNT(*) AS n FROM shared_invites WHERE id = ?").bind(open.id).first<Json>()).n).toBe(0);
    const mine = (await pullVaults(owner, `${v}:0:0`)).vaults[0];
    expect(mine.rekeyNeeded).toBe(true);
    expect(mine.members.map((m: Json) => m.memberId)).not.toContain(bId);
  });

  it("rekey_staleVersionConflicts_successDeletesInvitesAndSendsTheWrapOnce", async () => {
    const owner = await user(), b = await user();
    const v = await makeVault(owner);
    const bId = await join(owner, v, b, "edit");
    const oId = await ownerMemberId(v, owner);
    await invite(owner, v);
    const wraps = [{ memberId: oId, wrappedKey: '{"o":1}' }, { memberId: bId, wrappedKey: '{"b":1}' }];
    const stale = await call("POST", `/v1/shared/vaults/${v}/rekey`, { fromVersion: 5, toVersion: 6, wraps }, owner.token);
    expect([stale.status, ((await stale.json()) as Json).error]).toEqual([409, "rekey_conflict"]);
    const skip = await call("POST", `/v1/shared/vaults/${v}/rekey`, { fromVersion: 1, toVersion: 3, wraps }, owner.token);
    expect(skip.status).toBe(400);
    const unknown = await call("POST", `/v1/shared/vaults/${v}/rekey`, { fromVersion: 1, toVersion: 2, wraps: [{ memberId: uuid(), wrappedKey: "{}" }] }, owner.token);
    expect([unknown.status, ((await unknown.json()) as Json).error]).toEqual([400, "unknown_member"]);
    const ok = await call("POST", `/v1/shared/vaults/${v}/rekey`, { fromVersion: 1, toVersion: 2, wraps }, owner.token);
    expect([ok.status, await ok.json()]).toEqual([200, { keyVersion: 2 }]);
    expect((await env.DB.prepare("SELECT COUNT(*) AS n FROM shared_invites WHERE vault_id = ?").bind(v).first<Json>()).n).toBe(0);
    const first = (await pullVaults(b, `${v}:0:1:1`)).vaults[0];
    expect(first).toMatchObject({ keyVersion: 2, rekeyNeeded: false, wrappedKey: '{"b":1}', wrappedKeyVersion: 2 });
    const again = (await pullVaults(b, `${v}:0:${first.membersVersion}:2`)).vaults[0];
    expect(again).toMatchObject({ wrappedKey: null, wrappedKeyVersion: null });
    expect(again.members).toBeUndefined();
  });
});

describe("shared members: limits", () => {
  it("limits_memberJoinedInviteAndLiveRows", async () => {
    const owner = await user(), a = await user();
    const full = await makeVault(owner);
    await seedMembers(full, 24);
    const inv = await invite(owner, full);
    const over = await call("POST", `/v1/shared/invites/${inv.id}/redeem`, redeemBody(inv.token), a.token);
    expect([over.status, ((await over.json()) as Json).error]).toEqual([403, "member_limit"]);

    const busy = await user();
    for (let i = 0; i < 20; i++) {
      const other = uuid();
      await env.DB.prepare("INSERT INTO shared_vaults (id, home_user_id, created_at) VALUES (?, ?, ?)").bind(other, uuid(), new Date().toISOString()).run();
      await env.DB.prepare("INSERT INTO shared_members (id, vault_id, user_id, role, created_at) VALUES (?, ?, ?, 'view', ?)").bind(uuid(), other, busy.userId, new Date().toISOString()).run();
    }
    const room = await makeVault(owner);
    const inv2 = await invite(owner, room);
    const joined = await call("POST", `/v1/shared/invites/${inv2.id}/redeem`, redeemBody(inv2.token), busy.token);
    expect([joined.status, ((await joined.json()) as Json).error]).toEqual([403, "joined_limit"]);

    const crowded = await makeVault(owner);
    for (let i = 0; i < 10; i++) expect((await invite(owner, crowded)).res.status).toBe(201);
    const eleventh = await invite(owner, crowded);
    expect([eleventh.res.status, ((await eleventh.res.json()) as Json).error]).toEqual([403, "invite_limit"]);

    const rows = await makeVault(owner);
    const live = item(), dead = { id: uuid(), deleted: true, blob: null };
    await call("POST", "/v1/sync", { items: [], shared: [{ vault: rows, keyVersion: 1, items: [live, dead] }] }, owner.token);
    expect((await env.DB.prepare("SELECT item_count FROM shared_vaults WHERE id = ?").bind(rows).first<Json>()).item_count).toBe(1);
  });
});

describe("shared members: hand over", () => {
  it("accept_overTheHomedLimitIsRefused_successMovesHome", async () => {
    const home = await user(), other = await user();
    const v = await makeVault(home);
    const oId = await join(home, v, other, "edit");
    const homeId = await ownerMemberId(v, home);
    const notOwner = await call("POST", `/v1/shared/vaults/${v}/handover`, { memberId: oId }, home.token);
    expect([notOwner.status, ((await notOwner.json()) as Json).error]).toEqual([403, "not_owner"]);
    await call("PUT", `/v1/shared/vaults/${v}/members/${oId}`, { role: "owner" }, home.token);
    expect((await call("POST", `/v1/shared/vaults/${v}/handover`, { memberId: oId }, home.token)).status).toBe(204);
    expect((await pullVaults(other, `${v}:0:0`)).vaults[0].handoverTo).toBe(oId);
    expect((await call("POST", `/v1/shared/vaults/${v}/handover/accept`, undefined, home.token)).status).toBe(403);

    for (let i = 0; i < 5; i++) await makeVault(other);
    const refused = await call("POST", `/v1/shared/vaults/${v}/handover/accept`, undefined, other.token);
    expect([refused.status, ((await refused.json()) as Json).error]).toEqual([403, "shared_vault_limit"]);

    const spare = (await env.DB.prepare("SELECT id FROM shared_vaults WHERE home_user_id = ? LIMIT 1").bind(other.userId).first<Json>())!.id;
    expect((await call("DELETE", `/v1/shared/vaults/${spare}`, undefined, other.token)).status).toBe(204);
    const accepted = await call("POST", `/v1/shared/vaults/${v}/handover/accept`, undefined, other.token);
    expect([accepted.status, await accepted.json()]).toEqual([200, { home: oId }]);
    const after = (await pullVaults(home, `${v}:0:0`)).vaults[0];
    expect(after).toMatchObject({ home: oId, handoverTo: null });
    expect(homeId).not.toBe(oId);
    // The former home member is now an ordinary owner and may leave.
    expect((await call("DELETE", `/v1/shared/vaults/${v}/members/${homeId}`, undefined, home.token)).status).toBe(204);
  });
});

describe("shared members: roster versions", () => {
  it("rosterChain_sendsEveryMissedVersionInOrder_nonMemberGetsNothing", async () => {
    const owner = await user(), stranger = await user();
    const v = await makeVault(owner);
    const { rosterItemId } = await import("../src/shared-vaults.ts");
    const rosterId = await rosterItemId(v);
    const blobs = ["QUFB", "QkJC", "Q0ND"];
    for (const blob of blobs) {
      const res = (await (await call("POST", "/v1/sync", { items: [], shared: [{ vault: v, keyVersion: 1, items: [{ id: rosterId, deleted: false, blob }] }] }, owner.token)).json()) as Json;
      expect(res.shared[0].cursor).toBeGreaterThan(0);
    }
    const all = (await pullVaults(owner, `${v}:0:0`)).vaults[0];
    expect(all.rosterChain.map((r: Json) => [r.version, r.roster])).toEqual([[2, "QUFB"], [3, "QkJC"], [4, "Q0ND"]]);
    expect(all.rosterChain.map((r: Json) => r.keyVersion)).toEqual([1, 1, 1]);
    expect(Object.keys(all.rosterChain[0])).toEqual(["version", "roster", "keyVersion"]);
    const behind = (await pullVaults(owner, `${v}:3:2`)).vaults[0];
    expect(behind.rosterChain.map((r: Json) => r.version)).toEqual([3, 4]);
    expect((await pullVaults(owner, `${v}:3:4`)).vaults[0].rosterChain).toBeUndefined();
    expect(await pullVaults(stranger, `${v}:0:0`)).toEqual({ vaults: [], gone: [v] });
    await call("DELETE", `/v1/shared/vaults/${v}`, undefined, owner.token);
    expect((await env.DB.prepare("SELECT COUNT(*) AS n FROM shared_roster_versions WHERE vault_id = ?").bind(v).first<Json>()).n).toBe(0);
  });
});

describe("shared members: bounds", () => {
  it("keyBlob_acceptsAWholeRosterSized25MemberBlob", async () => {
    const owner = await user();
    const v = await makeVault(owner);
    const big = "QUJD".repeat(3000);
    const ok = await call("POST", `/v1/shared/vaults/${v}/invites`, { id: uuid(), role: "edit", redeemHash: hashOf(token()), previewBlob: "QUJD", keyBlob: big, keyVersion: 1, inviteSig: SIG }, owner.token);
    expect(ok.status).toBe(201);
    const over = await call("POST", `/v1/shared/vaults/${v}/invites`, { id: uuid(), role: "edit", redeemHash: hashOf(token()), previewBlob: "QUJD", keyBlob: "QUJD".repeat(8200), keyVersion: 1, inviteSig: SIG }, owner.token);
    expect(over.status).toBe(400);
  });

  it("create_refusedWhenTheAccountIsAlreadyInTwentyVaults", async () => {
    const busy = await user();
    for (let i = 0; i < 20; i++) {
      const other = uuid();
      await env.DB.prepare("INSERT INTO shared_vaults (id, home_user_id, created_at) VALUES (?, ?, ?)").bind(other, uuid(), new Date().toISOString()).run();
      await env.DB.prepare("INSERT INTO shared_members (id, vault_id, user_id, role, created_at) VALUES (?, ?, ?, 'view', ?)").bind(uuid(), other, busy.userId, new Date().toISOString()).run();
    }
    const res = await call("POST", "/v1/shared/vaults", { id: uuid() }, busy.token);
    expect([res.status, ((await res.json()) as Json).error]).toEqual([403, "joined_limit"]);
  });

  it("rosterHistory_keepsTheNewest100", async () => {
    const owner = await user();
    const v = await makeVault(owner);
    const { rosterItemId } = await import("../src/shared-vaults.ts");
    const rosterId = await rosterItemId(v);
    for (let i = 0; i < 102; i++) {
      await call("POST", "/v1/sync", { items: [], shared: [{ vault: v, keyVersion: 1, items: [{ id: rosterId, deleted: false, blob: "QUFB" }] }] }, owner.token);
    }
    const r = await env.DB.prepare("SELECT COUNT(*) AS n, MIN(version) AS lo, MAX(version) AS hi FROM shared_roster_versions WHERE vault_id = ?").bind(v).first<Json>();
    expect(r).toEqual({ n: 100, lo: 4, hi: 103 });
  });

  it("totalRows_tombstonesStopAtThreeTimesTheItemLimit", async () => {
    const owner = await user();
    const v = await makeVault(owner);
    await env.DB.prepare("INSERT INTO settings (key, value) VALUES ('shared_vault_items', '2') ON CONFLICT(key) DO UPDATE SET value = excluded.value").run();
    try {
      const tombs = (n: number) => Array.from({ length: n }, () => ({ id: uuid(), deleted: true, blob: null }));
      const push = async (n: number) =>
        (((await (await call("POST", "/v1/sync", { items: [], shared: [{ vault: v, keyVersion: 1, items: tombs(n) }] }, owner.token)).json()) as Json).shared[0]);
      expect((await push(6)).cursor).toBe(6);
      expect((await push(1)).error).toBe("quota_exceeded");
    } finally {
      await env.DB.prepare("DELETE FROM settings WHERE key = 'shared_vault_items'").run();
    }
  });
});
