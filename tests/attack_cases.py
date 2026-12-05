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
