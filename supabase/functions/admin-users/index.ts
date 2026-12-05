// New Rüf — admin-users (Supabase Edge Function)
// Lets an ADMIN create logins and reset passwords from the app.
// The service key never leaves Supabase: it's read from the function's environment.
// Deploy: Supabase → Edge Functions → Deploy a new function → Via Editor → name "admin-users" → paste → Deploy.
// Then in the function's Details/Settings turn OFF "Verify JWT" (this code checks the user itself).

import { createClient } from "npm:@supabase/supabase-js@2.110.0";

// only the New Rüf app may call this from a browser
const ALLOWED = new Set(["https://app.newruf.com"]);
let cors: Record<string, string> = {};
function setCors(req: Request) {
  const origin = req.headers.get("Origin") ?? "";
  cors = {
    "Access-Control-Allow-Origin": ALLOWED.has(origin) ? origin : "https://app.newruf.com",
    "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Vary": "Origin",
  };
}
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...cors, "Content-Type": "application/json" } });

const ROLES = new Set(["admin", "supervisor", "rep"]);
const clean = (v: unknown, max = 120) => (typeof v === "string" ? v.trim().slice(0, max) : "");

Deno.serve(async (req) => {
  setCors(req);
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "POST") return json({ error: "Use POST" }, 405);
  try {
    return await handle(req);
  } catch (e) {
    return json({ error: "Server error: " + (e instanceof Error ? e.message : String(e)) }, 500);
  }
});

function serviceKey(): string {
  try {
    const keys = JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS") ?? "{}");
    const first = keys.default ?? Object.values(keys)[0];
    if (typeof first === "string" && first) return first;
  } catch { /* ignore */ }
  const legacy = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (legacy) return legacy;
  throw new Error("missing service key in function environment");
}

async function handle(req: Request): Promise<Response> {
  const url = Deno.env.get("SUPABASE_URL")!;
  const service = serviceKey();
  const auth = req.headers.get("Authorization") ?? "";

  // 1) who is calling? must be a signed-in, active admin.
  //    Profile reads/writes use the caller's own login, so the database rules still apply to them.
  const publicKey = req.headers.get("apikey") ?? Deno.env.get("SUPABASE_ANON_KEY") ?? "";
  const asCaller = createClient(url, publicKey, { global: { headers: { Authorization: auth } }, auth: { persistSession: false } });
  const admin = createClient(url, service, { auth: { persistSession: false } });
  const token = auth.replace(/^Bearer\s+/i, "");
  const { data: who } = await asCaller.auth.getUser(token);
  if (!who?.user) return json({ error: "Please sign in again." }, 401);
  const { data: me, error: meErr } = await asCaller.from("profiles").select("role, active").eq("id", who.user.id).maybeSingle();
  if (meErr) return json({ error: "Couldn't check your role: " + meErr.message }, 500);
  if (!me || me.role !== "admin" || me.active === false) return json({ error: "Only admins can do this." }, 403);

  let body: Record<string, unknown>;
  try { body = await req.json(); } catch { return json({ error: "Bad request" }, 400); }
  const action = clean(body.action, 30);

  // 2) create a login + profile
  if (action === "create") {
    const email = clean(body.email, 200).toLowerCase();
    const password = typeof body.password === "string" ? body.password : "";
    const full_name = clean(body.full_name);
    const role = ROLES.has(clean(body.role, 20)) ? clean(body.role, 20) : "rep";
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return json({ error: "Type a valid email." }, 400);
    if (password.length < 8) return json({ error: "Password needs at least 8 characters." }, 400);
    if (!full_name) return json({ error: "Type the person's name." }, 400);

    const { data: created, error } = await admin.auth.admin.createUser({
      email, password, email_confirm: true, user_metadata: { full_name },
    });
    if (error) return json({ error: /already/i.test(error.message) ? "There is already a login with this email." : error.message }, 400);

    const supervisor_id = role === "rep" && clean(body.supervisor_id, 60) ? clean(body.supervisor_id, 60) : null;
    const { error: pErr } = await asCaller.from("profiles").upsert({
      id: created.user.id, email, full_name, role,
      title: clean(body.title) || (role === "supervisor" ? "Sales Supervisor" : role === "admin" ? "Admin" : "Sales Rep"),
      phone: clean(body.phone, 30) || null, supervisor_id, active: true,
    });
    if (pErr) return json({ error: pErr.message }, 400);
    return json({ ok: true, id: created.user.id });
  }

  // 3) set a new password for someone
  if (action === "reset_password") {
    const id = clean(body.id, 60);
    const password = typeof body.password === "string" ? body.password : "";
    if (!id) return json({ error: "Missing person." }, 400);
    if (password.length < 8) return json({ error: "Password needs at least 8 characters." }, 400);
    const { error } = await admin.auth.admin.updateUserById(id, { password });
    if (error) return json({ error: error.message }, 400);
    return json({ ok: true });
  }

  // 4) turn a login on/off (off = can't sign in at all)
  if (action === "set_active") {
    const id = clean(body.id, 60);
    const active = body.active === true;
    if (!id) return json({ error: "Missing person." }, 400);
    if (id === who.user.id) return json({ error: "You can't turn off your own login." }, 400);
    const { error } = await admin.auth.admin.updateUserById(id, { ban_duration: active ? "none" : "876000h" });
    if (error) return json({ error: error.message }, 400);
    const { error: pErr } = await asCaller.from("profiles").update({ active }).eq("id", id);
    if (pErr) return json({ error: pErr.message }, 400);
    return json({ ok: true });
  }

  // 5) delete a supervisor or rep for good
  if (action === "delete") {
    const id = clean(body.id, 60);
    if (!id) return json({ error: "Missing person." }, 400);
    if (id === who.user.id) return json({ error: "You can't delete your own login." }, 400);
    const { data: target, error: tErr } = await asCaller.from("profiles").select("role, full_name").eq("id", id).maybeSingle();
    if (tErr) return json({ error: tErr.message }, 400);
    if (!target) return json({ error: "This person no longer exists." }, 404);
    if (target.role === "admin") return json({ error: "Admins can't be deleted here. Change their role first." }, 400);
    const { count, error: cErr } = await asCaller.from("jobs").select("id", { count: "exact", head: true }).eq("rep_id", id);
    if (cErr) return json({ error: cErr.message }, 400);
    if ((count ?? 0) > 0) return json({ error: `${target.full_name || "This person"} still has ${count} job${count === 1 ? "" : "s"}. Turn the login off instead, so the sales history stays.` }, 409);
    const { error } = await admin.auth.admin.deleteUser(id);
    if (error) return json({ error: error.message }, 400);
    return json({ ok: true });
  }

  if (action === "ping") return json({ ok: true });
  return json({ error: "Unknown action" }, 400);
}
