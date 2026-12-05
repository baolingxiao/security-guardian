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
