"""One "should report" (pos) and one "should not report" (neg) sample per rule in rules/app_rules.json.

Samples are tiny synthetic snippets written to a tmp dir at test time. test_attack_rules.py enforces
that every rule id in app_rules.json has an entry here.
"""
CASES: dict[str, dict] = {}


def case(rule_id: str, pos: dict, neg: dict, mode: str = "scan-code") -> None:
    assert rule_id not in CASES, rule_id
    CASES[rule_id] = {"pos": pos, "neg": neg, "mode": mode}


# ----------------------------------------------------------------- uploads
case("JS-UPLOAD-001",
     {"server/upload.js": "const multer = require('multer');\nconst upload = multer({ dest: 'uploads/', limits: { fileSize: 1e6 } });\napp.post('/avatar', upload.single('f'), h);\n"},
     {"server/upload.js": "const multer = require('multer');\nconst upload = multer({ dest: 'uploads/', limits: { fileSize: 1e6 },\n  fileFilter: (req, file, cb) => cb(null, ['image/png'].includes(file.mimetype)) });\n"})
case("JS-UPLOAD-002",
     {"server/upload.js": "const upload = multer({ storage, fileFilter: onlyImages });\n"},
     {"server/upload.js": "const upload = multer({ storage, fileFilter: onlyImages, limits: { fileSize: 5 * 1024 * 1024 } });\n"})
case("BL-UPLOAD-003",
     {"api/upload.ts": "const ALLOWED_MIME = ['image/png', 'image/svg+xml'];\nexport async function POST(req) { const f = await req.formData(); await upload(f); }\n"},
     {"api/upload.ts": "import DOMPurify from 'isomorphic-dompurify';\nconst ALLOWED_MIME = ['image/png', 'image/svg+xml'];\nexport async function POST(req) { const f = await req.formData(); await upload(DOMPurify.sanitize(f)); }\n"})
case("PY-UPLOAD-002",
     {"app/main.py": "from fastapi import FastAPI, UploadFile\napp = FastAPI()\n@app.post('/up')\nasync def up(file: UploadFile):\n    data = await file.read()\n    open('/data/' + 'x', 'wb').write(data)\n"},
     {"app/main.py": "from fastapi import FastAPI, UploadFile, HTTPException\nALLOWED_TYPES = {'image/png'}\napp = FastAPI()\n@app.post('/up')\nasync def up(file: UploadFile):\n    if file.content_type not in ALLOWED_TYPES:\n        raise HTTPException(400)\n"})

# ----------------------------------------------------------------- OTP / login / session / OAuth / CSRF / JWT / seeds
case("AUTH-OTP-001",
     {"api/otp.js": "const code = String(Math.floor(Math.random() * 1e6)).padStart(6, '0');\nawait sendSms(phone, code); // otp\n"},
     {"api/otp.js": "const code = String(crypto.randomInt(0, 1e6)).padStart(6, '0');\nawait sendSms(phone, code); // otp\n"})
case("AUTH-OTP-002",
     {"api/otp.js": "router.post('/verify-otp', async (req, res) => {\n  const row = await db.otp.find(req.body.phone);\n  if (row.code === req.body.code) return res.json({ ok: true });\n  res.status(400).end();\n});\n"},
     {"api/otp.js": "router.post('/verify-otp', async (req, res) => {\n  const row = await db.otp.find(req.body.phone);\n  if (row.attempts >= 5) return res.status(429).end();\n  if (row.code === req.body.code) return res.json({ ok: true });\n  await db.otp.increment(row.id);\n});\n"})
case("AUTH-OTP-003",
     {"api/otp.js": "await db.insert(otps).values({ phone, otp_code: code });\n"},
     {"api/otp.js": "await db.insert(otps).values({ phone, otp_code: code, expires_at: new Date(Date.now() + 600000) });\n"})
case("AUTH-OTP-004",
     {"api/otp.js": "await sendSms(phone, code);\nres.json({ ok: true, verification_code: code });\n"},
     {"api/otp.js": "await sendSms(phone, code);\nres.json({ ok: true, sent: true });\n"})
case("AUTH-ENUM-001",
     {"api/login.js": "const u = await findUser(email);\nif (!u) return res.status(404).json({ error: 'User not found' });\nif (!(await check(password, u.hash))) return res.status(401).json({ error: 'Wrong password' });\n"},
     {"api/login.js": "const u = await findUser(email);\nif (!u || !(await check(password, u.hash))) return res.status(401).json({ error: 'Invalid email or password' });\n"})
case("AUTH-RESET-003",
     {"api/forgot.js": "const link = `https://${req.headers.host}/reset?token=${token}`;\nawait mail(email, link);\n"},
     {"api/forgot.js": "const link = `${process.env.APP_URL}/reset?token=${token}`;\nawait mail(email, link);\n"})
case("AUTH-RESET-004",
     {"api/reset.js": "const row = await db.resetTokens.findOne({ token: req.body.resetToken });\nconst hash = await bcrypt.hash(req.body.password, 12);\nawait db.users.update({ id: row.userId }, { password: hash });\n"},
     {"api/reset.js": "const row = await db.resetTokens.findOne({ token: req.body.resetToken });\nconst hash = await bcrypt.hash(req.body.password, 12);\nawait db.users.update({ id: row.userId }, { password: hash });\nawait db.resetTokens.deleteOne({ id: row.id });\n"})
case("AUTH-REAUTH-001",
     {"api/account.js": "router.post('/change-password', auth, async (req, res) => {\n  await setPass(req.user.id, req.body.newPassword);\n});\n"},
     {"api/account.js": "router.post('/change-password', auth, async (req, res) => {\n  if (!(await bcrypt.compare(req.body.currentPassword, req.user.hash))) return res.status(403).end();\n  await setPass(req.user.id, req.body.newPassword);\n});\n"})
case("AUTH-SESSION-001",
     {"server/auth.js": "const session = require('express-session');\napp.post('/login', async (req, res) => {\n  const u = await check(req.body);\n  req.session.userId = u.id;\n  res.redirect('/');\n});\n"},
     {"server/auth.js": "const session = require('express-session');\napp.post('/login', async (req, res) => {\n  const u = await check(req.body);\n  req.session.regenerate(() => { req.session.userId = u.id; res.redirect('/'); });\n});\n"})
case("AUTH-SESSION-002",
     {"server/auth.js": "app.post('/logout', (req, res) => {\n  res.redirect('/');\n});\n"},
     {"server/auth.js": "app.post('/logout', (req, res) => {\n  req.session.destroy(() => res.redirect('/'));\n});\n"})
case("AUTH-JWT-005",
     {"server/token.js": "const token = jwt.sign({ sub: user.id }, process.env.JWT_SECRET || 'secret', { expiresIn: '1h' });\n"},
     {"server/token.js": "const token = jwt.sign({ sub: user.id }, process.env.JWT_SECRET, { expiresIn: '1h' });\n"})
case("AUTH-TOKEN-001",
     {"src/login.ts": "localStorage.setItem('access_token', data.token);\n"},
     {"src/login.ts": "localStorage.setItem('theme', 'dark');\n"})
case("AUTH-OAUTH-001",
     {"api/oauth.js": "const url = `https://github.com/login/oauth/authorize?client_id=${id}&redirect_uri=${cb}`;\nres.redirect(url);\n"},
     {"api/oauth.js": "const state = crypto.randomBytes(16).toString('hex');\nreq.session.oauthState = state;\nconst url = `https://github.com/login/oauth/authorize?client_id=${id}&redirect_uri=${cb}&state=${state}`;\nres.redirect(url);\n"})
case("AUTH-OAUTH-002",
     {"api/oauth.js": "app.get('/auth/github/callback', async (req, res) => {\n  const r = await fetch('https://github.com/login/oauth/access_token', { method: 'POST', body: { code: req.query.code } });\n});\n"},
     {"api/oauth.js": "app.get('/auth/github/callback', async (req, res) => {\n  if (req.query.state !== req.session.oauthState) return res.status(400).end();\n  const r = await fetch('https://github.com/login/oauth/access_token', { method: 'POST', body: { code: req.query.code } });\n});\n"})
case("AUTH-OAUTH-003",
     {"src/auth.ts": "const url = `${issuer}/authorize?client_id=${id}&response_type=token&redirect_uri=${cb}`;\n"},
     {"src/auth.ts": "const url = `${issuer}/authorize?client_id=${id}&response_type=code&code_challenge=${c}&state=${s}`;\n"})
case("AUTH-CSRF-001",
     {"server/app.js": "const session = require('express-session');\napp.use(session({ secret: process.env.S }));\napp.post('/transfer', doTransfer);\n"},
     {"server/app.js": "const session = require('express-session');\napp.use(session({ secret: process.env.S, cookie: { sameSite: 'lax', secure: true } }));\napp.post('/transfer', doTransfer);\n"})
case("AUTH-SEED-001",
     {"prisma/seed.ts": "await prisma.user.create({ data: { email: 'admin@x.com', role: 'admin', password: await hash('admin123') } });\n"},
     {"prisma/seed.ts": "await prisma.user.create({ data: { email: 'admin@x.com', role: 'admin', password: await hash(process.env.ADMIN_PASSWORD) } });\n"})

# ----------------------------------------------------------------- payments / race / coupon / referral
case("BL-PAY-005",
     {"api/cart.js": "// stripe checkout\nconst quantity = Number(req.body.quantity);\nconst total = product.price * quantity;\n"},
     {"api/cart.js": "// stripe checkout\nconst quantity = Number(req.body.quantity);\nif (!Number.isInteger(quantity) || quantity < 1 || quantity > 99) return res.status(400).end();\n"})
case("BL-PAY-006",
     {"api/checkout.js": "const session = await stripe.checkout.sessions.create({\n  line_items: [{ price: req.body.priceId, quantity: 1 }],\n});\nconst priceId = req.body.priceId;\n"},
     {"api/checkout.js": "const PRICE_IDS = { pro: process.env.PRICE_PRO };\nconst priceId = req.body.priceId;\nif (!Object.values(PRICE_IDS).includes(priceId)) throw new Error('bad');\nconst session = await stripe.checkout.sessions.create({ line_items: [{ price: priceId, quantity: 1 }] });\n"})
case("BL-PAY-007",
     {"app/success/page.tsx": "export default async function Page({ searchParams }) {\n  const id = searchParams.session_id;\n  await db.user.update({ where: { id: me.id }, data: { isPro: true } });\n}\n"},
     {"app/success/page.tsx": "export default async function Page({ searchParams }) {\n  const id = searchParams.session_id;\n  const s = await stripe.checkout.sessions.retrieve(id);\n  if (s.payment_status === 'paid') await db.user.update({ where: { id: me.id }, data: { isPro: true } });\n}\n"})
case("BL-PAY-008",
     {"api/webhook.js": "const event = stripe.webhooks.constructEvent(raw, sig, whsec);\nif (event.type === 'checkout.session.completed') await grant(event.id);\n"},
     {"api/webhook.js": "const event = stripe.webhooks.constructEvent(raw, sig, whsec);\nif (event.type === 'checkout.session.completed') await grant(event.id);\nif (event.type === 'customer.subscription.deleted') await revoke(event.id);\n"})
case("BL-COUPON-001",
     {"api/coupon.js": "export async function applyCoupon(code, user) {\n  const coupon = await db.coupon.findUnique({ where: { code } });\n  await db.order.update({ data: { discount: coupon.percent } });\n}\n"},
     {"api/coupon.js": "export async function applyCoupon(code, user) {\n  const coupon = await db.coupon.findUnique({ where: { code } });\n  if (coupon.timesRedeemed >= coupon.maxRedemptions) throw new Error('used up');\n  await db.order.update({ data: { discount: coupon.percent } });\n}\n"})
case("BL-RACE-001",
     {"api/spend.py": "def spend(user, amount):\n    acct = Account.objects.get(user=user)\n    acct.balance -= amount\n    acct.save()\n"},
     {"api/spend.py": "from django.db import transaction\ndef spend(user, amount):\n    with transaction.atomic():\n        acct = Account.objects.select_for_update().get(user=user)\n        acct.balance -= amount\n        acct.save()\n"})
case("BL-REFERRAL-001",
     {"api/signup.js": "if (req.body.referrerCode) {\n  const ref = await findByCode(req.body.referrerCode);\n  await addCredits(ref.id, 100); // referral reward\n}\n"},
     {"api/signup.js": "if (req.body.referrerCode) {\n  const ref = await findByCode(req.body.referrerCode);\n  if (ref.id !== newUser.id && newUser.emailVerified) await addCredits(ref.id, 100); // referral reward\n}\n"})

# ----------------------------------------------------------------- permissions / multi-tenant / Supabase / Firebase / GraphQL / cron
case("BL-TENANT-001",
     {"app/api/invoices/[id]/route.ts": "export async function GET(req, { params }) {\n  const inv = await prisma.invoice.findUnique({ where: { id: params.id } });\n  return Response.json(inv);\n}\n\n\n\n\n\nexport const scope = 'orgId';\n"},
     {"app/api/invoices/[id]/route.ts": "// org_id scoped app\nexport async function GET(req, { params }) {\n  const s = await auth();\n  const inv = await prisma.invoice.findFirst({ where: { id: params.id, orgId: s.orgId } });\n  return Response.json(inv);\n}\n"})
case("BL-EXPOSE-001",
     {"api/me.js": "app.get('/api/me', auth, async (req, res) => {\n  const user = await db.user.findUnique({ where: { id: req.user.id } });\n  res.json(user);\n});\n"},
     {"api/me.js": "app.get('/api/me', auth, async (req, res) => {\n  const user = await db.user.findUnique({ where: { id: req.user.id }, select: { id: true, name: true } });\n  res.json(user);\n});\n"})
case("BL-PAGE-001",
     {"api/list.js": "const limit = Number(req.query.limit);\nconst rows = await db.post.findMany({ take: limit });\n"},
     {"api/list.js": "const limit = Math.min(Number(req.query.limit) || 20, 100);\nconst rows = await db.post.findMany({ take: limit });\n"})
case("BL-PAGE-002",
     {"app/api/posts/route.ts": "export async function GET() {\n  const rows = await prisma.post.findMany();\n  return Response.json(rows);\n}\n"},
     {"app/api/posts/route.ts": "export async function GET() {\n  const rows = await prisma.post.findMany({ take: 50 });\n  return Response.json(rows);\n}\n"})
case("BL-CRON-001",
     {"app/api/cron/digest/route.ts": "export async function GET() {\n  await sendDigestEmails();\n  return Response.json({ ok: true });\n}\n"},
     {"app/api/cron/digest/route.ts": "export async function GET(req) {\n  if (req.headers.get('authorization') !== `Bearer ${process.env.CRON_SECRET}`) return new Response('no', { status: 401 });\n  await sendDigestEmails();\n}\n"})
case("BL-MASS-002",
     {"lib/guard.ts": "const { data } = await supabase.auth.getUser();\nif (data.user.user_metadata.role === 'admin') showAdmin();\n"},
     {"lib/guard.ts": "const { data } = await supabase.auth.getUser();\nif (data.user.app_metadata.role === 'admin') showAdmin();\n"})
case("BL-GQL-001",
     {"server/gql.js": "const server = new ApolloServer({ typeDefs, resolvers });\n"},
     {"server/gql.js": "import depthLimit from 'graphql-depth-limit';\nconst server = new ApolloServer({ typeDefs, resolvers, validationRules: [depthLimit(8)] });\n"})
case("BL-GQL-002",
     {"server/gql.js": "const server = new ApolloServer({ typeDefs, resolvers, introspection: true });\n"},
     {"server/gql.js": "const server = new ApolloServer({ typeDefs, resolvers, introspection: process.env.NODE_ENV !== 'production' });\n"})
PROFILES = "create table public.profiles (\n  id uuid primary key,\n  name text,\n  role text default 'user',\n  credits int default 0\n);\nalter table public.profiles enable row level security;\n"
case("BL-RLS-003",
     {"supabase/migrations/001.sql": PROFILES + "create policy \"own update\" on public.profiles for update using (auth.uid() = id);\n"},
     {"supabase/migrations/001.sql": PROFILES + "create policy \"own update\" on public.profiles for update using (auth.uid() = id);\nrevoke update on public.profiles from authenticated;\ngrant update (name) on public.profiles to authenticated;\n"})
case("BL-STORAGE-001",
     {"supabase/migrations/002.sql": "insert into storage.buckets (id, name, public) values ('contracts', 'contracts', true);\n"},
     {"supabase/migrations/002.sql": "insert into storage.buckets (id, name, public) values ('contracts', 'contracts', false);\n"})
case("BL-STORAGE-002",
     {"supabase/migrations/003.sql": "create policy \"upload\" on storage.objects for insert to authenticated with check (bucket_id = 'avatars');\n"},
     {"supabase/migrations/003.sql": "create policy \"upload\" on storage.objects for insert to authenticated with check (bucket_id = 'avatars' and (storage.foldername(name))[1] = auth.uid()::text);\n"})
case("BL-RPC-001",
     {"supabase/migrations/004.sql": "create or replace function public.add_credits(uid uuid, n int) returns void\nlanguage plpgsql security definer set search_path = '' as $$\nbegin\n  update public.profiles set credits = credits + n where id = uid;\nend;\n$$;\n"},
     {"supabase/migrations/004.sql": "create or replace function public.add_credits(n int) returns void\nlanguage plpgsql security definer set search_path = '' as $$\nbegin\n  update public.profiles set credits = credits + n where id = auth.uid();\nend;\n$$;\n"})
case("BL-FIREBASE-004",
     {"firestore.rules": "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{db}/documents {\n    match /users/{userId} {\n      allow read: if request.auth.uid == userId;\n      allow update: if request.auth.uid == userId;\n    }\n  }\n}\n// fields: name, role, credits\n"},
     {"firestore.rules": "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{db}/documents {\n    match /users/{userId} {\n      allow update: if request.auth.uid == userId && request.resource.data.diff(resource.data).affectedKeys().hasOnly(['name']);\n    }\n  }\n}\n// fields: name, role, credits\n"})

# ----------------------------------------------------------------- AI / LLM
case("BL-AI-005",
     {"agent/browse.ts": "import OpenAI from 'openai';\nconst html = await (await fetch(url)).text();\nconst r = await openai.chat.completions.create({ model: 'gpt-4o-mini', max_tokens: 500, tools,\n  messages: [{ role: 'user', content: 'Summarise: ' + html }] });\n"},
     {"agent/browse.ts": "import OpenAI from 'openai';\nconst html = await (await fetch(url)).text();\nconst r = await openai.chat.completions.create({ model: 'gpt-4o-mini', max_tokens: 500, tools,\n  messages: [{ role: 'user', content: '<untrusted_document>' + html + '</untrusted_document>' }] });\n"})
case("BL-AI-006",
     {"components/Chat.tsx": "import { useChat } from 'ai/react';\nexport function Msg({ m }) { return <div dangerouslySetInnerHTML={{ __html: m.content }} />; }\n"},
     {"components/Chat.tsx": "import { useChat } from 'ai/react';\nimport DOMPurify from 'isomorphic-dompurify';\nexport function Msg({ m }) { return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(m.content) }} />; }\n"})
case("BL-AI-007",
     {"api/ask.py": "from openai import OpenAI\nclient = OpenAI()\ndef ask(q):\n    completion = client.chat.completions.create(model='gpt-4o-mini', max_tokens=200, messages=[{'role': 'user', 'content': q}])\n    sql = completion.choices[0].message.content\n    return cursor.execute(completion.choices[0].message.content)\n"},
     {"api/ask.py": "from openai import OpenAI\nclient = OpenAI()\nQUERIES = {'sales': 'select sum(total) from orders where org = %s'}\ndef ask(q, org):\n    completion = client.chat.completions.create(model='gpt-4o-mini', max_tokens=200, messages=[{'role': 'user', 'content': q}])\n    key = completion.choices[0].message.content.strip()\n    return cursor.execute(QUERIES[key], (org,))\n"})
case("BL-AI-008",
     {"lib/bot.ts": "import Anthropic from '@anthropic-ai/sdk';\nconst system = `You are support. Use API key ${process.env.STRIPE_SECRET_KEY} when needed.`;\n"},
     {"lib/bot.ts": "import Anthropic from '@anthropic-ai/sdk';\nconst system = `You are support. Be concise and polite.`;\n"})
case("BL-AI-009",
     {"app/api/chat/route.ts": "import OpenAI from 'openai';\nexport async function POST(req) {\n  const body = await req.json();\n  const model = body.model;\n  return openai.chat.completions.create({ model, max_tokens: 500, messages: body.messages });\n}\n"},
     {"app/api/chat/route.ts": "import OpenAI from 'openai';\nconst ALLOWED_MODELS = ['gpt-4o-mini'];\nexport async function POST(req) {\n  const body = await req.json();\n  const model = body.model;\n  if (!ALLOWED_MODELS.includes(model)) return new Response('bad', { status: 400 });\n}\n"})
case("BL-AI-010",
     {"app/api/chat/route.ts": "import OpenAI from 'openai';\nconst openai = new OpenAI();\nexport async function POST(req) {\n  const { messages } = await req.json();\n  return Response.json(await openai.chat.completions.create({ model: 'gpt-4o-mini', max_tokens: 300, messages }));\n}\n"},
     {"app/api/chat/route.ts": "import OpenAI from 'openai';\nimport { auth } from '@/auth';\nconst openai = new OpenAI();\nexport async function POST(req) {\n  const s = await auth();\n  if (!s) return new Response('no', { status: 401 });\n  const { messages } = await req.json();\n  return Response.json(await openai.chat.completions.create({ model: 'gpt-4o-mini', max_tokens: 300, messages }));\n}\n"})
case("BL-AI-011",
     {"agent/tools.ts": "export const tools = [\n  { type: 'function', function: { name: 'issue_refund', parameters: { orderId: 'string' } } },\n];\nasync function run(call) { return stripe.refunds.create({ payment_intent: call.args.orderId }); }\n"},
     {"agent/tools.ts": "export const tools = [\n  { type: 'function', function: { name: 'issue_refund', parameters: { orderId: 'string' } } },\n];\nasync function run(call, user) {\n  const o = await getOrder(call.args.orderId);\n  if (o.ownerId !== user.id) throw new Error('forbidden');\n  return requestUserConfirmation(o);\n}\n"})

# ----------------------------------------------------------------- injection
case("JS-NOSQL-001",
     {"server/login.js": "const mongoose = require('mongoose');\napp.post('/login', async (req, res) => {\n  const u = await User.findOne({ email: req.body.email, password: req.body.password });\n});\n"},
     {"server/login.js": "const mongoose = require('mongoose');\nmongoose.set('sanitizeFilter', true);\napp.post('/login', async (req, res) => {\n  const u = await User.findOne({ email: req.body.email, password: req.body.password });\n});\n"})
case("PY-NOSQL-001",
     {"app/db.py": "from pymongo import MongoClient\nfrom flask import request\ndef login():\n    return users.find_one(request.json)\n"},
     {"app/db.py": "from pymongo import MongoClient\nfrom flask import request\ndef login():\n    email = request.json.get('email')\n    if not isinstance(email, str):\n        return None\n    return users.find_one({'email': {'$eq': email}})\n"})
case("JS-SSTI-001",
     {"server/render.js": "app.post('/preview', (req, res) => res.send(ejs.render(req.body.template, {})));\n"},
     {"server/render.js": "app.post('/preview', (req, res) => res.send(ejs.render(TEMPLATE, { name: req.body.name })));\n"})
case("PY-SSTI-001",
     {"app/views.py": "from flask import request\nfrom jinja2 import Environment\nenv = Environment()\n@app.route('/p')\ndef p():\n    return env.from_string(request.args['t']).render()\n"},
     {"app/views.py": "from flask import request\nfrom jinja2 import Environment\nenv = Environment()\n@app.route('/p')\ndef p():\n    return env.from_string('Hello {{ n }}').render(n=request.args['t'])\n"})
case("JS-PROTO-001",
     {"server/settings.js": "const _ = require('lodash');\napp.post('/settings', (req, res) => { _.merge(user.settings, req.body); res.end(); });\n"},
     {"server/settings.js": "const _ = require('lodash');\nconst Settings = z.object({ theme: z.string() });\napp.post('/settings', (req, res) => { _.merge(user.settings, Settings.parse(req.body)); res.end(); });\n"})
case("JS-REDOS-001",
     {"server/search.js": "const re = new RegExp(req.query.q, 'i');\n"},
     {"server/search.js": "const escapeStringRegexp = require('escape-string-regexp');\nconst re = new RegExp(escapeStringRegexp(req.query.q), 'i');\n"})
case("PY-REDOS-001",
     {"app/search.py": "import re\nfrom flask import request\ndef s():\n    return re.search(request.args['q'], text)\n"},
     {"app/search.py": "import re\nfrom flask import request\ndef s():\n    return re.search(re.escape(request.args['q']), text)\n"})
case("JS-CSV-001",
     {"api/export.js": "const csv = Papa.unparse(rows);\nres.setHeader('Content-Type', 'text/csv');\nres.send(csv);\n"},
     {"api/export.js": "const csv = Papa.unparse(rows, { escapeFormulae: true });\nres.setHeader('Content-Type', 'text/csv');\nres.send(csv);\n"})
case("PY-CSV-001",
     {"app/export.py": "import csv\nfrom django.http import HttpResponse\ndef export(request):\n    resp = HttpResponse(content_type='text/csv')\n    w = csv.writer(resp)\n    for u in users: w.writerow([u.name])\n    return resp\n"},
     {"app/export.py": "import csv\nfrom django.http import HttpResponse\ndef cell(v):\n    return \"'\" + v if str(v).startswith(('=', '+', '-', '@')) else v\ndef export(request):\n    resp = HttpResponse(content_type='text/csv')\n    w = csv.writer(resp)\n    for u in users: w.writerow([cell(u.name)])\n    return resp\n"})
case("JS-EMAIL-001",
     {"api/contact.js": "const nodemailer = require('nodemailer');\nawait transporter.sendMail({ to: ADMIN, subject: 'Contact', html: `<p>${req.body.message}</p>` });\n"},
     {"api/contact.js": "const nodemailer = require('nodemailer');\nconst escapeHtml = require('escape-html');\nawait transporter.sendMail({ to: ADMIN, subject: 'Contact', html: `<p>${escapeHtml(req.body.message)}</p>` });\n"})
case("PY-EMAIL-001",
     {"app/mail.py": "from django.core.mail import send_mail\ndef contact(request):\n    html_message = f\"<p>{request.POST['message']}</p>\"\n    send_mail('Contact', '', 'a@x', ['b@x'], html_message=html_message)\n"},
     {"app/mail.py": "from django.core.mail import send_mail\nfrom django.utils.html import escape\ndef contact(request):\n    html_message = f\"<p>{escape(request.POST['message'])}</p>\"\n    send_mail('Contact', '', 'a@x', ['b@x'], html_message=html_message)\n"})
case("JS-XXE-001",
     {"server/xml.js": "const libxmljs = require('libxmljs');\nconst doc = libxmljs.parseXml(req.body, { noent: true });\n"},
     {"server/xml.js": "const libxmljs = require('libxmljs');\nconst doc = libxmljs.parseXml(req.body);\n"})
case("PY-XXE-001",
     {"app/xml.py": "from lxml import etree\ndef parse(data):\n    return etree.fromstring(data)\n"},
     {"app/xml.py": "from defusedxml.lxml import fromstring\ndef parse(data):\n    return fromstring(data)  # lxml-compatible API\n"})
case("JS-SSRF-002",
     {"server/hooks.js": "async function notify(account, event) {\n  await fetch(account.webhookUrl, { method: 'POST', body: JSON.stringify(event) });\n}\n"},
     {"server/hooks.js": "const { isPrivate } = require('./net');\nasync function notify(account, event) {\n  if (await isPrivate(account.webhookUrl)) return;\n  await fetch(account.webhookUrl, { method: 'POST', body: JSON.stringify(event) });\n}\n"})
case("PY-SSRF-002",
     {"app/hooks.py": "import requests\ndef notify(account, event):\n    requests.post(account.webhook_url, json=event, timeout=5)\n"},
     {"app/hooks.py": "import requests, ipaddress, socket\nfrom urllib.parse import urlparse\ndef notify(account, event):\n    ip = ipaddress.ip_address(socket.gethostbyname(urlparse(account.webhook_url).hostname))\n    if ip.is_private or ip.is_loopback:\n        return\n    requests.post(account.webhook_url, json=event, timeout=5, allow_redirects=False)\n"})

# ----------------------------------------------------------------- secrets / config
case("SECRET-CLIENT-002",
     {"src/components/Chat.tsx": "'use client';\nimport OpenAI from 'openai';\nconst openai = new OpenAI({ apiKey: process.env.NEXT_PUBLIC_OPENAI_KEY, dangerouslyAllowBrowser: true });\n"},
     {"src/components/Chat.tsx": "'use client';\nexport async function ask(q) { return fetch('/api/chat', { method: 'POST', body: JSON.stringify({ q }) }); }\n"},
     mode="scan-secrets")
case("SECRET-LOG-001",
     {"server/auth.js": "app.post('/login', (req, res) => {\n  console.log('login attempt', req.body.email, req.body.password);\n});\n"},
     {"server/auth.js": "app.post('/login', (req, res) => {\n  console.log('login attempt', req.body.email);\n  console.log('Invalid password');\n});\n"},
     mode="scan-secrets")
case("DEPLOY-SRCMAP-001",
     {"next.config.js": "module.exports = { productionBrowserSourceMaps: true };\n"},
     {"next.config.js": "module.exports = { productionBrowserSourceMaps: false };\n"},
     mode="scan-deployment")

# ----------------------------------------------------------------- deployment
case("DEPLOY-DBADMIN-001",
     {"docker-compose.yml": "services:\n  db:\n    image: postgres:16\n  adminer:\n    image: adminer\n    ports:\n      - \"8080:8080\"\n"},
     {"docker-compose.yml": "services:\n  db:\n    image: postgres:16\n  adminer:\n    image: adminer\n    ports:\n      - \"127.0.0.1:8080:8080\"\n"},
     mode="scan-deployment")
case("DEPLOY-S3-001",
     {"infra/s3.tf": "resource \"aws_s3_bucket_public_access_block\" \"b\" {\n  bucket = aws_s3_bucket.b.id\n  block_public_acls = false\n}\n"},
     {"infra/s3.tf": "resource \"aws_s3_bucket_public_access_block\" \"b\" {\n  bucket = aws_s3_bucket.b.id\n  block_public_acls = true\n}\n"},
     mode="scan-deployment")
case("DEPLOY-S3-002",
     {"infra/s3.tf": "resource \"aws_s3_bucket_acl\" \"b\" {\n  bucket = aws_s3_bucket.b.id\n  acl = \"public-read-write\"\n}\n"},
     {"infra/s3.tf": "resource \"aws_s3_bucket_acl\" \"b\" {\n  bucket = aws_s3_bucket.b.id\n  acl = \"private\"\n}\n"},
     mode="scan-deployment")
case("DEPLOY-BACKUP-001",
     {"public/backup.sql": "-- dump\nCREATE TABLE users (id int);\n", "public/index.html": "<html></html>\n"},
     {"backups/backup.sql": "-- dump\nCREATE TABLE users (id int);\n", "public/index.html": "<html></html>\n"},
     mode="scan-deployment")

# ----------------------------------------------------------------- abuse / resource exhaustion
case("BL-EMAIL-001",
     {"api/invite.js": "app.post('/invite', async (req, res) => {\n  await transporter.sendMail({ to: req.body.email, subject: 'Join us', text: 'hi' });\n  res.end();\n});\n"},
     {"api/invite.js": "const rateLimit = require('express-rate-limit');\napp.post('/invite', rateLimit({ windowMs: 60000, max: 3 }), async (req, res) => {\n  await transporter.sendMail({ to: req.body.email, subject: 'Join us', text: 'hi' });\n});\n"})
case("BL-SMS-001",
     {"api/sms.js": "const twilio = require('twilio')(sid, token);\napp.post('/send-code', async (req, res) => {\n  await twilio.messages.create({ to: req.body.phone, from: FROM, body: code });\n});\n"},
     {"api/sms.js": "const twilio = require('twilio')(sid, token);\napp.post('/send-code', limiter, async (req, res) => {\n  await twilio.messages.create({ to: req.body.phone, from: FROM, body: code });\n});\n"})
case("JS-BODY-001",
     {"server/app.js": "app.use(express.json({ limit: '100mb' }));\n"},
     {"server/app.js": "app.use(express.json({ limit: '1mb' }));\n"})

# ----------------------------------------------------------------- supply chain
case("DEP-SLOP-001",
     {"package.json": "{\"name\":\"app\",\"dependencies\":{\"react\":\"18.2.0\"}}\n", "package-lock.json": "{\"packages\":{\"node_modules/react\":{\"version\":\"18.2.0\"}}}\n",
      "src/a.ts": "import React from 'react';\nimport { magicPdf } from 'react-pdf-magic-export';\nimport fs from 'node:fs';\nimport x from '@/lib/x';\nimport p from 'path';\n"},
     {"package.json": "{\"name\":\"app\",\"dependencies\":{\"react\":\"18.2.0\",\"react-pdf-magic-export\":\"1.0.0\"}}\n",
      "package-lock.json": "{\"packages\":{\"node_modules/react\":{\"version\":\"18.2.0\"},\"node_modules/react-pdf-magic-export\":{\"version\":\"1.0.0\"}}}\n",
      "src/a.ts": "import React from 'react';\nimport { magicPdf } from 'react-pdf-magic-export';\nimport fs from 'node:fs';\nimport x from '@/lib/x';\nimport p from 'path';\n"},
     mode="scan-dependencies")
