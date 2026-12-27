const express = require("express");
const crypto = require("crypto");
const cors = require("cors");
require("dotenv").config({ path: require("path").join(__dirname, ".env") });
const db = require("./database.cjs");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cookieParser = require("cookie-parser");
const path = require("path");
let nodemailer;
try { nodemailer = require("nodemailer"); } catch (_) { nodemailer = null; }

const app = express();
const AUTH_SECRET = process.env.JWT_SECRET;
const AUTH_COOKIE = "klea_auth";

app.use(cors({ origin: process.env.APP_ORIGIN || true, credentials: true }));
app.use(express.json({ limit: "10mb" }));
app.use(cookieParser());

// Prevent browsers and mobile webviews from silently reusing stale CRM/auth HTML.
app.use((req, res, next) => {
    if (/\.(html|js|css|svg)$/i.test(req.path) || req.path === "/" || req.path === "/index.html" || req.path === "/auth.html") {
        res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, proxy-revalidate");
        res.setHeader("Pragma", "no-cache");
        res.setHeader("Expires", "0");
    }
    next();
});

app.get("/", (req, res) => res.sendFile(path.join(__dirname, "auth.html")));
app.get("/auth.html", (req, res) => res.sendFile(path.join(__dirname, "auth.html")));

function authTokenFor(user) {
    if (!AUTH_SECRET) throw new Error("JWT_SECRET is missing from .env");
    return jwt.sign({ sub: String(user.id), role: user.role }, AUTH_SECRET, { expiresIn: "12h", issuer: "klea-properties" });
}
function authenticate(req, res, next) {
    try {
        const token = req.cookies?.[AUTH_COOKIE] || String(req.headers.authorization || "").replace(/^Bearer\s+/i, "");
        if (!token || !AUTH_SECRET) return res.status(401).json({ message: "Please log in to continue", code: "AUTH_REQUIRED" });
        const decoded = jwt.verify(token, AUTH_SECRET, { issuer: "klea-properties" });
        req.auth = { id: Number(decoded.sub), role: decoded.role };
        next();
    } catch (_) { return res.status(401).json({ message: "Your session has expired. Please log in again.", code: "AUTH_INVALID" }); }
}
function requireAdmin(req, res, next) {
    if (req.auth?.role !== "admin") return res.status(403).json({ message: "Administrator access is required", code: "ADMIN_ONLY" });
    next();
}

app.get("/api/auth/config", (req, res) => res.setHeader("Cache-Control", "no-store").json({ googleClientId: process.env.GOOGLE_CLIENT_ID || "" }));

app.post("/api/auth/register", async (req, res) => {
    try {
        const role = String(req.body.role || "").toLowerCase();
        const email = normalizeEmail(req.body.email), phone = normalizePhone(req.body.phone);
        const password = String(req.body.password || "");
        if (!["admin", "tenant", "landlord"].includes(role)) return res.status(400).json({ message: "Choose admin, tenant, or landlord account type." });
        if ((!email && !phone) || password.length < 10) return res.status(400).json({ message: "Enter an email address or phone number and a password of at least 10 characters." });
        let linkedId = null, accountName = String(req.body.name || "").trim();
        if (role === "tenant" || role === "landlord") {
            const table = role === "tenant" ? "tenants" : "landlords";
            const clauses = [], params = [];
            if (email) { clauses.push("LOWER(email)=?"); params.push(email); }
            if (phone) { const variants = phoneVariants(phone); clauses.push(`phone IN (${variants.map(()=>'?').join(',')})`); params.push(...variants); }
            const [matches] = await db.query(`SELECT id,name,email,phone FROM ${table} WHERE (${clauses.join(" OR ")}) ${role === "tenant" ? "AND COALESCE(is_deleted,0)=0" : ""} ORDER BY id`, params);
            const exact = matches.filter(r => (!email || normalizeEmail(r.email) === email) && (!phone || phoneVariants(phone).includes(normalizePhone(r.phone))));
            if (!matches.length || (email && phone && exact.length !== 1) || exact.length > 1) {
                return res.status(403).json({ message: matches.length ? "The email and phone do not identify the same CRM record. Please ask the property manager to verify your contact details." : `Your ${role} record was not found. Ask the property manager to add or verify your contact details first.` });
            }
            const matched = email && phone ? exact[0] : matches[0];
            if ((email && normalizeEmail(matched.email) !== email) || (phone && !phoneVariants(phone).includes(normalizePhone(matched.phone)))) return res.status(403).json({ message: "The contact details do not match the same CRM record. Please verify them with the property manager." });
            linkedId = matched.id; accountName = matched.name || accountName;
        } else {
            const bootstrap = String(process.env.ADMIN_BOOTSTRAP_CODE || "");
            if (!bootstrap || String(req.body.adminCode || "") !== bootstrap) return res.status(403).json({ message: "Admin accounts can only be created with the administrator setup code." });
            if (!accountName) return res.status(400).json({ message: "Enter the account name." });
        }
        const contacts = [];
        if (email) { contacts.push("LOWER(email)=?"); }
        if (phone) contacts.push(`phone IN (${phoneVariants(phone).map(()=>'?').join(',')})`);
        const contactParams = [...(email ? [email] : []), ...(phone ? phoneVariants(phone) : [])];
        const [dupes] = await db.query(`SELECT id,role,linked_record_id FROM users WHERE ${contacts.join(" OR ")} ORDER BY id`, contactParams);
        if (dupes.length) {
            const same = role !== "admin" && dupes.some(u => u.role === role && Number(u.linked_record_id) === Number(linkedId));
            if (same) return res.status(409).json({ message: "An account is already registered for this CRM record. Sign in or use Forgot password to recover access.", code: "ACCOUNT_EXISTS" });
            return res.status(409).json({ message: "This email or phone is already linked to another Klea account. Ask the property manager to resolve the contact conflict; no existing account was changed.", code: "CONTACT_IN_USE" });
        }
        const passwordHash = await bcrypt.hash(password, 12);
        const [result] = await db.query("INSERT INTO users(name,email,phone,password_hash,role,linked_record_id,is_active) VALUES(?,?,?,?,?,?,1)", [accountName, email, phone, passwordHash, role, linkedId]);
        res.status(201).json({ message: "Account created. You can now sign in.", userId: result.insertId });
    } catch (e) {
        const duplicate = e.code === "ER_DUP_ENTRY";
        res.status(duplicate ? 409 : 500).json({ message: duplicate ? "This email or phone is already linked to a Klea account. Sign in or contact the property manager." : "Could not create account. Confirm the database connection and authentication tables are available.", error: process.env.NODE_ENV === "development" ? e.message : undefined });
    }
});

app.post("/api/auth/login", async (req, res) => {
    try {
        const role = String(req.body.role || "").toLowerCase();
        const identifier = String(req.body.identifier || req.body.email || req.body.phone || "").trim();
        const password = String(req.body.password || "");
        if (!["admin", "tenant", "landlord"].includes(role) || !identifier || !password) return res.status(400).json({ message: "Account type, email/phone, and password are required." });
        const isEmail = identifier.includes("@");
        const contactSql = isEmail ? "LOWER(email)=LOWER(?)" : `phone IN (${phoneVariants(identifier).map(()=>'?').join(',')})`;
        const contactParams = isEmail ? [identifier.toLowerCase()] : phoneVariants(identifier);
        const [rows] = await db.query(`SELECT id,name,email,phone,password_hash,role,linked_record_id,is_active FROM users WHERE ${contactSql} ORDER BY id`, contactParams);
        const user = rows.find(r => r.role === role);
        if (!user) {
            if (rows.length) return res.status(403).json({ message: `This contact belongs to a ${rows[0].role} account. Choose that account type to sign in.` });
            if (role !== "admin") {
                const table = role === "tenant" ? "tenants" : "landlords";
                const [crm] = await db.query(`SELECT id FROM ${table} WHERE ${contactSql} ${role === "tenant" ? "AND COALESCE(is_deleted,0)=0" : ""} LIMIT 1`, contactParams);
                if (crm.length) return res.status(401).json({ message: "Your CRM contact exists, but a login account has not been registered yet. Choose Create account or ask the property manager for help." });
            }
            return res.status(401).json({ message: "The account details are incorrect." });
        }
        if (!user.is_active) return res.status(403).json({ message: "This Klea account is inactive. Contact the property manager." });
        if (!(await bcrypt.compare(password, user.password_hash))) return res.status(401).json({ message: "The account details are incorrect." });
        if (role === "tenant" || role === "landlord") {
            const table = role === "tenant" ? "tenants" : "landlords";
            const [linked] = await db.query(`SELECT id FROM ${table} WHERE id=? ${role === "tenant" ? "AND COALESCE(is_deleted,0)=0" : ""} LIMIT 1`, [user.linked_record_id]);
            if (!user.linked_record_id || !linked.length) return res.status(403).json({ message: "Your account is not correctly linked to an active CRM record. Contact the property manager." });
        }
        const token = authTokenFor(user);
        res.cookie(AUTH_COOKIE, token, { httpOnly: true, secure: process.env.NODE_ENV === "production", sameSite: "lax", maxAge: 12 * 60 * 60 * 1000, path: "/" });
        res.json({ message: "Login successful", role: user.role, redirect: role === "admin" ? "/index.html" : role === "tenant" ? "/tenant-portal.html" : "/landlord-portal.html", user: { id: user.id, name: user.name, email: user.email, role: user.role } });
    } catch (e) { res.status(500).json({ message: "Login service is unavailable. Check JWT_SECRET and the database connection.", error: process.env.NODE_ENV === "development" ? e.message : undefined }); }
});
// ============================================================
// PASSWORD RESET + GOOGLE SIGN-IN (configuration via .env)
// ============================================================
function resetCodeHash(code, salt) {
    return crypto.createHmac("sha256", process.env.OTP_PEPPER || AUTH_SECRET || "klea-reset-config-required").update(`${salt}:${code}`).digest("hex");
}
async function sendResetEmail(to, code) {
    if (!nodemailer || !process.env.SMTP_HOST || !process.env.SMTP_USER || !process.env.SMTP_PASS) throw new Error("Email delivery is not configured. Set SMTP_HOST, SMTP_USER and SMTP_PASS in .env.");
    const transporter = nodemailer.createTransport({ host: process.env.SMTP_HOST, port: Number(process.env.SMTP_PORT || 587), secure: String(process.env.SMTP_SECURE || "false") === "true", auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS } });
    await transporter.sendMail({ from: process.env.SMTP_FROM || process.env.SMTP_USER, to, subject: "Klea password reset code", text: `Your Klea password reset code is ${code}. It expires in ${Number(process.env.OTP_EXPIRY_MINUTES || 10)} minutes. If you did not request this, ignore this message.` });
}
async function sendResetSms(to, code) {
    const username = process.env.AT_USERNAME, apiKey = process.env.AT_API_KEY, sender = process.env.AT_SENDER_ID;
    if (!username || !apiKey) throw new Error("SMS delivery is not configured. Set AT_USERNAME and AT_API_KEY in .env.");
    const smsTo = String(to).replace(/\s+/g, "").replace(/^0/, "+254").replace(/^254/, "+254");
    const body = new URLSearchParams({ username, to: smsTo, message: `Your Klea password reset code is ${code}. It expires in ${Number(process.env.OTP_EXPIRY_MINUTES || 10)} minutes.` });
    if (sender) body.set("from", sender);
    const response = await fetch(process.env.AT_SMS_URL || "https://api.africastalking.com/version1/messaging", { method: "POST", headers: { "apiKey": apiKey, "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" }, body });
    if (!response.ok) throw new Error(`SMS provider returned HTTP ${response.status}.`);
}
app.post("/api/auth/forgot-password/request", async (req, res) => {
    try {
        const contact = String(req.body.contact || "").trim();
        if (!contact) return res.status(400).json({ message: "Enter your registered email address or phone number." });
        const isEmail = contact.includes("@");
        const phoneList = phoneVariants(contact);
        const [users] = await db.query(`SELECT id,email,phone FROM users WHERE is_active=1 AND ${isEmail ? "LOWER(email)=LOWER(?)" : `phone IN (${phoneList.map(()=>"?").join(",")})`} LIMIT 1`, isEmail ? [contact.toLowerCase()] : phoneList);
        if (!users.length) return res.status(404).json({ message: "Email or phone not registered." });
        const user = users[0], destination = isEmail ? user.email : user.phone;
        const [recentRequests] = await db.query("SELECT COUNT(*) AS total FROM password_reset_codes WHERE user_id=? AND created_at>DATE_SUB(NOW(), INTERVAL 15 MINUTE)", [user.id]);
        if (Number(recentRequests[0]?.total || 0) >= 3) return res.status(429).json({ message: "Too many verification requests. Please wait 15 minutes before trying again." });
        if (isEmail && !process.env.SMTP_HOST) return res.status(503).json({ message: "Email delivery is not configured yet. Add SMTP settings to .env." });
        if (!isEmail && !process.env.AT_API_KEY) return res.status(503).json({ message: "SMS delivery is not configured yet. Add Africa's Talking settings to .env." });
        const code = String(crypto.randomInt(0, 1000000)).padStart(6, "0"), salt = crypto.randomBytes(16).toString("hex"), codeHash = resetCodeHash(code, salt);
        const expires = Number(process.env.OTP_EXPIRY_MINUTES || 10);
        await db.query("INSERT INTO password_reset_codes(user_id,code_hash,code_salt,expires_at,used_at,created_at) VALUES(?,?,?,DATE_ADD(NOW(), INTERVAL ? MINUTE),NULL,NOW())", [user.id, codeHash, salt, expires]);
        try { if (isEmail) await sendResetEmail(destination, code); else await sendResetSms(destination, code); }
        catch (deliveryError) { await db.query("UPDATE password_reset_codes SET used_at=NOW() WHERE user_id=? AND code_hash=?", [user.id, codeHash]); throw deliveryError; }
        res.json({ message: `A verification code has been sent to your registered ${isEmail ? "email address" : "phone number"}.`, channel: isEmail ? "email" : "sms" });
    } catch (e) { res.status(500).json({ message: "Could not send the verification code.", error: process.env.NODE_ENV === "development" ? e.message : undefined }); }
});
app.post("/api/auth/forgot-password/verify", async (req, res) => {
    try {
        const contact = String(req.body.contact || "").trim(), code = String(req.body.code || "").trim();
        if (!contact || !/^\d{6}$/.test(code)) return res.status(400).json({ message: "Enter the six-digit verification code." });
        const isEmail = contact.includes("@");
        const phoneList = phoneVariants(contact);
        const [users] = await db.query(`SELECT id FROM users WHERE is_active=1 AND ${isEmail ? "LOWER(email)=LOWER(?)" : `phone IN (${phoneList.map(()=>"?").join(",")})`} LIMIT 1`, isEmail ? [contact.toLowerCase()] : phoneList);
        if (!users.length) return res.status(404).json({ message: "Email or phone not registered." });
        const [codes] = await db.query("SELECT id,code_hash,code_salt,attempts FROM password_reset_codes WHERE user_id=? AND used_at IS NULL AND expires_at>NOW() ORDER BY id DESC LIMIT 1", [users[0].id]);
        if (!codes.length || Number(codes[0].attempts || 0) >= 5) return res.status(400).json({ message: "The verification code is incorrect or has expired. Request a new code." });
        await db.query("UPDATE password_reset_codes SET attempts=attempts+1 WHERE id=?", [codes[0].id]);
        const suppliedHash = Buffer.from(resetCodeHash(code, codes[0].code_salt), "hex"), storedHash = Buffer.from(codes[0].code_hash, "hex");
        if (storedHash.length !== suppliedHash.length || !crypto.timingSafeEqual(storedHash, suppliedHash)) return res.status(400).json({ message: "The verification code is incorrect or has expired. Request a new code." });
        const resetToken = crypto.randomBytes(32).toString("hex"), tokenSalt = crypto.randomBytes(16).toString("hex"), tokenHash = resetCodeHash(resetToken, tokenSalt);
        await db.query("UPDATE password_reset_codes SET used_at=NOW(),reset_token_hash=?,reset_token_salt=?,reset_token_expires_at=DATE_ADD(NOW(), INTERVAL 10 MINUTE) WHERE id=?", [tokenHash, tokenSalt, codes[0].id]);
        res.json({ message: "Code verified. Set your new password.", resetToken });
    } catch (e) { res.status(500).json({ message: "Could not verify the code.", error: process.env.NODE_ENV === "development" ? e.message : undefined }); }
});
app.post("/api/auth/forgot-password/reset", async (req, res) => {
    try {
        const contact = String(req.body.contact || "").trim(), token = String(req.body.resetToken || ""), password = String(req.body.password || ""), confirm = String(req.body.confirmPassword || "");
        if (!contact || !token || password.length < 10) return res.status(400).json({ message: "A verified reset session and password of at least 10 characters are required." });
        if (password !== confirm) return res.status(400).json({ message: "The new passwords do not match." });
        const isEmail = contact.includes("@");
        const phoneList = phoneVariants(contact);
        const [users] = await db.query(`SELECT id FROM users WHERE is_active=1 AND ${isEmail ? "LOWER(email)=LOWER(?)" : `phone IN (${phoneList.map(()=>"?").join(",")})`} LIMIT 1`, isEmail ? [contact.toLowerCase()] : phoneList);
        if (!users.length) return res.status(404).json({ message: "Email or phone not registered." });
        const [rows] = await db.query("SELECT id,reset_token_hash,reset_token_salt FROM password_reset_codes WHERE user_id=? AND reset_token_expires_at>NOW() AND reset_token_hash IS NOT NULL ORDER BY id DESC LIMIT 1", [users[0].id]);
        if (!rows.length) return res.status(400).json({ message: "Your password reset session expired. Request a new code." });
        const actual = Buffer.from(rows[0].reset_token_hash, "hex"), expected = Buffer.from(resetCodeHash(token, rows[0].reset_token_salt), "hex");
        if (actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) return res.status(400).json({ message: "Invalid password reset session. Verify your code again." });
        const passwordHash = await bcrypt.hash(password, 12);
        await db.query("UPDATE users SET password_hash=? WHERE id=?", [passwordHash, users[0].id]);
        await db.query("UPDATE password_reset_codes SET reset_token_hash=NULL,reset_token_salt=NULL,reset_token_expires_at=NULL WHERE user_id=?", [users[0].id]);
        res.json({ message: "Your password has been updated. You can now sign in." });
    } catch (e) { res.status(500).json({ message: "Could not update your password.", error: process.env.NODE_ENV === "development" ? e.message : undefined }); }
});
app.post("/api/auth/google", async (req, res) => {
    try {
        const credential = String(req.body.credential || ""), clientId = process.env.GOOGLE_CLIENT_ID;
        if (!clientId) return res.status(503).json({ message: "Google sign-in is not configured. Add GOOGLE_CLIENT_ID to .env." });
        if (!credential) return res.status(400).json({ message: "Google credential is missing." });
        const response = await fetch("https://oauth2.googleapis.com/tokeninfo?id_token=" + encodeURIComponent(credential));
        if (!response.ok) return res.status(401).json({ message: "Google could not verify this sign-in." });
        const google = await response.json();
        if (google.aud !== clientId || google.email_verified !== "true" || !google.email) return res.status(401).json({ message: "Google account verification failed." });
        const email = normalizeEmail(google.email);
        const [users] = await db.query("SELECT id,name,email,phone,role,linked_record_id,is_active FROM users WHERE LOWER(email)=? LIMIT 1", [email]);
        let user = users[0] || null;
        if (!user) {
            const role = String(req.body.role || "").toLowerCase();
            if (!["tenant", "landlord"].includes(role)) return res.status(404).json({ message: "No Klea account is registered with this Google email. Admin accounts must be created using the administrator setup process." });
            const table = role === "tenant" ? "tenants" : "landlords";
            const [linked] = await db.query(`SELECT id,name,email,phone FROM ${table} WHERE LOWER(email)=? LIMIT 1`, [email]);
            if (!linked.length) return res.status(404).json({ message: "This Google email is not registered on a Klea tenant or landlord record. Ask the property manager to update your contact details." });
            const [existing] = await db.query("SELECT id FROM users WHERE LOWER(email)=? OR (phone IS NOT NULL AND phone=?) LIMIT 1", [email, linked[0].phone || null]);
            if (existing.length) return res.status(409).json({ message: "A Klea account already exists for this contact. Sign in using its registered account type." });
            const temporaryHash = await bcrypt.hash(crypto.randomBytes(48).toString("hex"), 12);
            const [created] = await db.query("INSERT INTO users(name,email,phone,password_hash,role,linked_record_id,is_active) VALUES(?,?,NULL,?,?,?,1)", [linked[0].name || google.name || email.split("@")[0], email, temporaryHash, role, linked[0].id]);
            user = { id: created.insertId, name: linked[0].name || google.name || email.split("@")[0], email, phone: null, role, linked_record_id: linked[0].id, is_active: 1 };
        }
        if (!user.is_active) return res.status(403).json({ message: "This Klea account is inactive." });
        const token = authTokenFor(user);
        res.cookie(AUTH_COOKIE, token, { httpOnly: true, secure: process.env.NODE_ENV === "production", sameSite: "lax", maxAge: 12 * 60 * 60 * 1000, path: "/" });
        res.json({ message: "Google sign-in successful.", role: user.role });
    } catch (e) { res.status(500).json({ message: "Google sign-in failed.", error: process.env.NODE_ENV === "development" ? e.message : undefined }); }
});

app.post("/api/auth/logout", (req, res) => { res.clearCookie(AUTH_COOKIE, { httpOnly: true, secure: process.env.NODE_ENV === "production", sameSite: "lax", path: "/" }); res.json({ message: "Logged out" }); });
app.get("/api/auth/me", authenticate, async (req, res) => {
    try { const [rows] = await db.query("SELECT id,name,email,phone,role,linked_record_id FROM users WHERE id=? AND is_active=1 LIMIT 1", [req.auth.id]); if (!rows.length) return res.status(401).json({ message: "Account is inactive" }); res.json(rows[0]); }
    catch (e) { res.status(500).json({ message: "Could not load account" }); }
});
async function getLinkedPortalUser(req, role) {
    const [rows] = await db.query("SELECT id,name,email,phone,role,linked_record_id,is_active FROM users WHERE id=? AND role=? AND is_active=1 LIMIT 1", [req.auth.id, role]);
    if (!rows.length || !rows[0].linked_record_id) return null;
    return rows[0];
}
app.get("/api/tenant-portal/me", authenticate, async (req,res) => {
    try {
        let account;
        if (req.auth.role === "tenant") account = await getLinkedPortalUser(req,"tenant");
        else if (req.auth.role === "admin") {
            const contact=String(req.query.contact||"").trim();
            if(!contact) return res.status(400).json({message:"A tenant email or phone is required for administrator preview."});
            const email=normalizeEmail(contact), variants=phoneVariants(contact), clauses=[], params=[];
            if(email){clauses.push("LOWER(email)=?");params.push(email);}
            if(variants.length){clauses.push(`phone IN (${variants.map(()=>"?").join(",")})`);params.push(...variants);}
            const [found]=await db.query(`SELECT id,name,email,phone FROM tenants WHERE (${clauses.join(" OR ")}) AND COALESCE(is_deleted,0)=0 ORDER BY id`,params);
            if(found.length!==1) return res.status(found.length?409:404).json({message:found.length?"That contact matches more than one tenant record. Ask an administrator to resolve it.":"No active tenant record was found for that contact."});
            account={...found[0],linked_record_id:found[0].id};
        } else return res.status(403).json({message:"Tenant portal access only."});
        if (!account) return res.status(403).json({message:"Your login is not linked to a tenant record. Contact the property manager."});
        const [tenants] = await db.query(`SELECT t.id,t.public_id,t.name,t.email,t.phone,t.deposit,t.wallet_balance,t.balance,t.arrears,t.status,t.unit_id,u.unit_code,u.unit_type,u.monthly_rate,u.status AS unit_status,p.public_id AS property_public_id,p.name AS property_name,p.location,p.payment_method,p.payment_account,COALESCE(ut.monthly_total,0) AS property_monthly_utilities FROM tenants t LEFT JOIN units u ON t.unit_id=u.id AND COALESCE(u.is_deleted,0)=0 LEFT JOIN properties p ON u.property_id=p.id AND COALESCE(p.is_deleted,0)=0 LEFT JOIN utilities ut ON ut.property_id=p.id AND COALESCE(ut.is_deleted,0)=0 WHERE t.id=? AND COALESCE(t.is_deleted,0)=0 LIMIT 1`,[account.linked_record_id]);
        if (!tenants.length) return res.status(404).json({message:"Your tenant record is no longer active. Contact the property manager."});
        const tenant = tenants[0];
        const [propertyTenantCount] = await db.query("SELECT COUNT(*) AS total FROM tenants WHERE unit_id IN (SELECT id FROM units WHERE property_id=(SELECT property_id FROM units WHERE id=?)) AND COALESCE(is_deleted,0)=0",[tenant.unit_id]);
        tenant.monthly_utilities = Number(tenant.property_monthly_utilities||0) / Math.max(1,Number(propertyTenantCount[0]?.total||1));
        tenant.monthly_charges = Number(tenant.monthly_rate||0) + tenant.monthly_utilities;
        const [paidThisMonth] = await db.query("SELECT COALESCE(SUM(amount),0) AS paid FROM payments WHERE tenant_id=? AND payment_date>=DATE_FORMAT(CURDATE(),'%Y-%m-01') AND payment_date<DATE_ADD(DATE_FORMAT(CURDATE(),'%Y-%m-01'),INTERVAL 1 MONTH)",[tenant.id]);
        tenant.paid_this_month = Number(paidThisMonth[0]?.paid||0);
        tenant.ledger_outstanding = tenant.paid_this_month - tenant.monthly_charges - Number(tenant.arrears||0);
        const [payments] = await db.query("SELECT id,amount,payment_method,payment_date,created_at FROM payments WHERE tenant_id=? ORDER BY payment_date DESC,id DESC LIMIT 100",[tenant.id]);
        const [invoices] = await db.query("SELECT id,public_id,invoice_type,item_description,amount,note,invoice_date,due_date,status FROM invoices WHERE tenant_id=? AND COALESCE(is_deleted,0)=0 ORDER BY invoice_date DESC,id DESC LIMIT 100",[tenant.id]);
        res.setHeader("Cache-Control","no-store"); res.json({tenant,payments,invoices});
    } catch(e) { console.error("Tenant portal data error:",e.message); res.status(500).json({message:"Could not load your tenant portal."}); }
});
app.get("/api/landlord-portal/me", authenticate, async (req,res) => {
    try {
        let account;
        if (req.auth.role === "landlord") account = await getLinkedPortalUser(req,"landlord");
        else if (req.auth.role === "admin") {
            const contact=String(req.query.contact||"").trim();
            if(!contact) return res.status(400).json({message:"A landlord email or phone is required for administrator preview."});
            const email=normalizeEmail(contact), variants=phoneVariants(contact), clauses=[], params=[];
            if(email){clauses.push("LOWER(email)=?");params.push(email);}
            if(variants.length){clauses.push(`phone IN (${variants.map(()=>"?").join(",")})`);params.push(...variants);}
            const [found]=await db.query(`SELECT id,name,email,phone FROM landlords WHERE (${clauses.join(" OR ")}) ORDER BY id`,params);
            if(found.length!==1) return res.status(found.length?409:404).json({message:found.length?"That contact matches more than one landlord record. Ask an administrator to resolve it.":"No landlord record was found for that contact."});
            account={...found[0],linked_record_id:found[0].id};
        } else return res.status(403).json({message:"Landlord portal access only."});
        if (!account) return res.status(403).json({message:"Your login is not linked to a landlord record. Contact the property manager."});
        const [properties] = await db.query(`SELECT p.id,p.public_id,p.name,p.location,p.image,p.payment_method,p.payment_account,p.management_fee_type,p.management_fee_value,COUNT(DISTINCT CASE WHEN COALESCE(u.is_deleted,0)=0 THEN u.id END) AS total_units,COUNT(DISTINCT CASE WHEN COALESCE(u.is_deleted,0)=0 AND u.status='Occupied' THEN u.id END) AS occupied_units,COALESCE(SUM(CASE WHEN COALESCE(u.is_deleted,0)=0 AND u.status='Occupied' THEN u.monthly_rate ELSE 0 END),0) AS scheduled_rent FROM properties p LEFT JOIN units u ON u.property_id=p.id WHERE p.landlord_id=? AND COALESCE(p.is_deleted,0)=0 GROUP BY p.id ORDER BY p.name`,[account.linked_record_id]);
        const ids=properties.map(p=>p.id); let units=[],utilities=[],expenses=[],invoices=[],paymentSummary=[];
        if(ids.length){const marks=ids.map(()=>'?').join(',');
            [units]=await db.query(`SELECT u.id,u.unit_code,u.unit_type,u.monthly_rate,u.status,p.id AS property_id,p.name AS property_name FROM units u JOIN properties p ON p.id=u.property_id WHERE p.landlord_id=? AND COALESCE(p.is_deleted,0)=0 AND COALESCE(u.is_deleted,0)=0 ORDER BY p.name,u.unit_code`,[account.linked_record_id]);
            [utilities]=await db.query(`SELECT ut.id,ut.property_id,ut.electricity,ut.water,ut.security,ut.internet,ut.cleaning,ut.trash,ut.loan_amount,ut.monthly_total,ut.cleared,p.name AS property_name FROM utilities ut JOIN properties p ON p.id=ut.property_id WHERE p.landlord_id=? AND COALESCE(p.is_deleted,0)=0 AND COALESCE(ut.is_deleted,0)=0 ORDER BY p.name`,[account.linked_record_id]);
            [expenses]=await db.query(`SELECT e.id,e.public_id,e.category,e.description,e.amount,e.expense_date,e.status,p.name AS property_name FROM expenses e JOIN properties p ON p.id=e.property_id WHERE p.landlord_id=? AND COALESCE(p.is_deleted,0)=0 AND COALESCE(e.is_deleted,0)=0 ORDER BY e.expense_date DESC,e.id DESC LIMIT 200`,[account.linked_record_id]);
            [invoices]=await db.query(`SELECT i.id,i.public_id,i.invoice_type,i.item_description,i.amount,i.invoice_date,i.due_date,i.status,p.name AS property_name FROM invoices i JOIN properties p ON p.id=i.property_id WHERE p.landlord_id=? AND COALESCE(p.is_deleted,0)=0 AND COALESCE(i.is_deleted,0)=0 ORDER BY i.invoice_date DESC,i.id DESC LIMIT 200`,[account.linked_record_id]);
            [paymentSummary]=await db.query(`SELECT p.id AS property_id,COALESCE(SUM(pay.amount),0) AS collected FROM properties p LEFT JOIN units u ON u.property_id=p.id AND COALESCE(u.is_deleted,0)=0 LEFT JOIN tenants t ON t.unit_id=u.id AND COALESCE(t.is_deleted,0)=0 LEFT JOIN payments pay ON pay.tenant_id=t.id WHERE p.landlord_id=? AND COALESCE(p.is_deleted,0)=0 GROUP BY p.id`,[account.linked_record_id]);
        }
        res.setHeader("Cache-Control","no-store"); res.json({landlord:{name:account.name,email:account.email,phone:account.phone},properties,units,utilities,expenses,invoices,paymentSummary});
    } catch(e) { console.error("Landlord portal data error:",e.message); res.status(500).json({message:"Could not load your landlord portal."}); }
});
app.get("/tenant-portal.html", authenticate, (req,res)=> {
    if(req.auth.role === "tenant" || (req.auth.role === "admin" && String(req.query.preview||"").trim())) return res.sendFile(path.join(__dirname,"tenant-portal.html"));
    return res.redirect(req.auth.role === "admin" ? "/index.html" : "/landlord-portal.html");
});
app.get("/landlord-portal.html", authenticate, (req,res)=> {
    if(req.auth.role === "landlord" || (req.auth.role === "admin" && String(req.query.preview||"").trim())) return res.sendFile(path.join(__dirname,"landlord-portal.html"));
    return res.redirect(req.auth.role === "admin" ? "/index.html" : "/tenant-portal.html");
});
app.get("/portal.html", authenticate, (req,res)=> res.redirect(req.auth.role === "admin" ? "/index.html" : req.auth.role === "tenant" ? "/tenant-portal.html" : "/landlord-portal.html"));
app.get("/index.html", authenticate, requireAdmin, (req, res) => res.sendFile(path.join(__dirname, "index.html")));

// Shared portal chat. Client identity is always derived from the authenticated account;
// administrator preview is limited to the selected CRM contact.
async function getPortalChatIdentity(req) {
    if(req.auth.role === "tenant" || req.auth.role === "landlord") {
        const [rows]=await db.query("SELECT email,role,linked_record_id FROM users WHERE id=? AND role=? AND is_active=1 LIMIT 1",[req.auth.id,req.auth.role]);
        if(!rows.length || !rows[0].linked_record_id) return null;
        const table=req.auth.role === "tenant" ? "tenants" : "landlords";
        const [records]=await db.query(`SELECT email FROM ${table} WHERE id=? LIMIT 1`,[rows[0].linked_record_id]);
        return records.length ? {email:records[0].email,role:req.auth.role} : null;
    }
    if(req.auth.role === "admin") {
        const role=String(req.query.role||req.body.role||"").toLowerCase();
        const contact=String(req.query.contact||req.body.contact||"").trim();
        if(!["tenant","landlord"].includes(role) || !contact) return null;
        const table=role === "tenant" ? "tenants" : "landlords";
        const email=normalizeEmail(contact), variants=phoneVariants(contact), clauses=[],params=[];
        if(email){clauses.push("LOWER(email)=?");params.push(email);}
        if(variants.length){clauses.push(`phone IN (${variants.map(()=>"?").join(",")})`);params.push(...variants);}
        const [rows]=await db.query(`SELECT email FROM ${table} WHERE (${clauses.join(" OR ")}) ${role === "tenant" ? "AND COALESCE(is_deleted,0)=0" : ""} LIMIT 2`,params);
        return rows.length===1 ? {email:rows[0].email,role} : null;
    }
    return null;
}
app.get("/api/portal/messages", authenticate, async(req,res)=>{
    try { const identity=await getPortalChatIdentity(req); if(!identity)return res.status(403).json({message:"Portal messaging identity could not be verified."});
        const [messages]=await db.query("SELECT id,sender,receiver,message_text,message_date,is_read,receiver_type FROM messages WHERE LOWER(sender)=LOWER(?) OR LOWER(receiver)=LOWER(?) ORDER BY message_date ASC,id ASC LIMIT 300",[identity.email,identity.email]);
        const ids=messages.map(m=>m.id);let attachments=[];if(ids.length){const [a]=await db.query(`SELECT id,message_id,file_name,file_type,file_size,file_data FROM message_attachments WHERE message_id IN (${ids.map(()=>"?").join(",")}) ORDER BY id`,ids);attachments=a;}
        res.setHeader("Cache-Control","no-store");res.json({messages:messages.map(m=>({...m,attachment:attachments.find(a=>Number(a.message_id)===Number(m.id))||null}))});
    } catch(e){console.error("Portal chat read error:",e.message);res.status(500).json({message:"Could not load portal messages."});}
});
app.post("/api/portal/messages", authenticate, async(req,res)=>{
    try { const identity=await getPortalChatIdentity(req); if(!identity)return res.status(403).json({message:"Portal messaging identity could not be verified."});
        const message=String(req.body.text||"").trim();if(!message)return res.status(400).json({message:"Enter a message first."});
        const [result]=await db.query("INSERT INTO messages(sender,receiver,message_text,message_date,is_read,receiver_type) VALUES(?, 'admin', ?, NOW(), 0, ?)",[identity.email,message,identity.role === "tenant" ? "Tenant" : "Landlord"]);
        const a=req.body.attachment;if(a&&a.dataUrl){if(String(a.dataUrl).length>8*1024*1024)return res.status(413).json({message:"Attachment is too large."});await db.query("INSERT INTO message_attachments(message_id,file_name,file_type,file_size,file_data) VALUES(?,?,?,?,?)",[result.insertId,String(a.name||"attachment").slice(0,255),String(a.type||"application/octet-stream").slice(0,120),Number(a.size||0),String(a.dataUrl)]);}
        res.status(201).json({message:"Message sent.",id:result.insertId});
    } catch(e){console.error("Portal chat send error:",e.message);res.status(500).json({message:"Could not send your message."});}
});

// Accounting import is registered before the general CRM API gate and protects itself.
app.get('/api/accounting/health', authenticate, requireAdmin, async (req,res)=>{
  try {
    const required=['chart_of_accounts','journal_entries','journal_lines','payment_allocations'];
    const [rows]=await db.query(`SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN (${required.map(()=>'?').join(',')})`,required);
    const present=new Set(rows.map(r=>r.TABLE_NAME));
    const missing=required.filter(name=>!present.has(name));
    if(missing.length) return res.status(503).json({ok:false,message:'Accounting migration is incomplete.',missing_tables:missing});
    res.setHeader('Cache-Control','no-store');
    res.json({ok:true,message:'Accounting API is available.',database:process.env.DB_NAME||null});
  } catch(e) {
    res.status(500).json({ok:false,message:'Could not verify accounting tables.',error:process.env.NODE_ENV==='development'?e.message:undefined});
  }
});

app.post('/api/accounting/backfill', authenticate, requireAdmin,async(req,res)=>{const c=await db.getConnection();try{await c.beginTransaction();let invoicesPosted=0,paymentsPosted=0,expensesPosted=0;
 const [invoices]=await c.query(`SELECT i.id,i.public_id,i.invoice_type,i.amount,i.invoice_date,i.property_id,i.tenant_id,i.status FROM invoices i WHERE COALESCE(i.is_deleted,0)=0 AND LOWER(COALESCE(i.status,'sent')) NOT IN ('cancelled','void','draft') AND NOT EXISTS(SELECT 1 FROM journal_entries je WHERE je.source_type='invoice' AND je.source_id=i.id) ORDER BY i.invoice_date,i.id`);
 for(const i of invoices){const typ=String(i.invoice_type||'rent').toLowerCase(),incomeCode=typ.includes('util')?'4200':(typ.includes('service')?'4100':(typ.includes('rent')?'4000':'4300'));await postSourceJournal(c,{entryDate:i.invoice_date,description:`Historical invoice ${i.public_id||i.id}`,sourceType:'invoice',sourceId:i.id,debitCode:'1100',creditCode:incomeCode,amount:i.amount,propertyId:i.property_id,tenantId:i.tenant_id});invoicesPosted++;}
 const [payments]=await c.query(`SELECT p.id,p.tenant_id,p.amount,p.payment_method,p.payment_date,u.property_id FROM payments p JOIN tenants t ON t.id=p.tenant_id LEFT JOIN units u ON u.id=t.unit_id WHERE NOT EXISTS(SELECT 1 FROM journal_entries je WHERE je.source_type='payment' AND je.source_id=p.id) ORDER BY p.payment_date,p.id`);
 for(const pmt of payments){await allocatePaymentToInvoices(c,pmt.id,pmt.tenant_id,pmt.amount);const mk=String(pmt.payment_method||'').toLowerCase(),debitCode=mk.includes('mpesa')||mk.includes('m-pesa')?'1010':(mk.includes('bank')?'1020':'1000');await postSourceJournal(c,{entryDate:pmt.payment_date,description:`Historical tenant payment ${pmt.id}`,sourceType:'payment',sourceId:pmt.id,debitCode,creditCode:'1100',amount:pmt.amount,propertyId:pmt.property_id,tenantId:pmt.tenant_id});paymentsPosted++;}
 const [expenses]=await c.query(`SELECT e.id,e.public_id,e.property_id,e.tenant_id,e.category,e.amount,e.payment_method,e.expense_date,e.status FROM expenses e WHERE COALESCE(e.is_deleted,0)=0 AND NOT EXISTS(SELECT 1 FROM journal_entries je WHERE je.source_type='expense' AND je.source_id=e.id) ORDER BY e.expense_date,e.id`);
 for(const ex of expenses){const mk=String(ex.payment_method||'').toLowerCase(),creditCode=String(ex.status||'paid').toLowerCase()==='paid'?(mk.includes('bank')?'1020':(mk.includes('mpesa')?'1010':'1000')):'2000',cat=String(ex.category||'').toLowerCase(),debitCode=cat.includes('maint')||cat.includes('repair')?'5100':(cat.includes('util')?'5200':'5000');await postSourceJournal(c,{entryDate:ex.expense_date,description:`Historical expense ${ex.public_id||ex.id}`,sourceType:'expense',sourceId:ex.id,debitCode,creditCode,amount:ex.amount,propertyId:ex.property_id,tenantId:ex.tenant_id});expensesPosted++;}
 await c.commit();res.json({message:'Historical CRM transactions imported into the accounting ledger.',invoices_posted:invoicesPosted,payments_posted:paymentsPosted,expenses_posted:expensesPosted,total_posted:invoicesPosted+paymentsPosted+expensesPosted});
 }catch(e){try{await c.rollback();}catch(_){}res.status(500).json({message:'Historical transaction import failed; no partial changes were committed.',error:process.env.NODE_ENV==='development'?e.message:undefined});}finally{c.release();}});

// All CRM API routes declared below this point require an authenticated admin.
app.use("/api", (req, res, next) => {
    // Authentication and portal endpoints enforce their own role/record-level
    // authorization. Keep them outside the admin-only CRM API gate. This exact
    // allowlist is intentionally narrow; all other CRM APIs remain admin-only.
    const selfAuthorizedPortalRoutes = new Set([
        "/auth/config",
        "/auth/register",
        "/auth/login",
        "/auth/google",
        "/auth/logout",
        "/auth/me",
        "/tenant-portal/me",
        "/landlord-portal/me",
        "/portal/messages"
    ]);
    if (selfAuthorizedPortalRoutes.has(req.path)) return next();
    authenticate(req, res, (err) => { if (err) return next(err); return requireAdmin(req, res, next); });
});


// ============================================================
// HAVEN HOMES COMPLETE API LAYER
// ============================================================


// ============================================================
// HELPER FUNCTIONS + KLEA IDENTITY SYSTEM
// ============================================================
function isValidId(value){ return Number.isInteger(Number(value)) && Number(value)>0; }
function normalizeEmail(value){ const v=String(value||'').trim().toLowerCase(); return v||null; }
function normalizePhone(value){ let v=String(value||'').trim().replace(/[\s()\-]/g,''); if(!v)return null; if(v.startsWith('+254'))v='0'+v.slice(4); else if(v.startsWith('254'))v='0'+v.slice(3); else if(/^[17]\d{8}$/.test(v))v='0'+v; return v; }
function phoneVariants(value){ const n=normalizePhone(value); if(!n)return []; const out=new Set([n]); if(/^0[17]\d{8}$/.test(n)){out.add('254'+n.slice(1));out.add('+254'+n.slice(1));out.add(n.slice(1));} return [...out]; }
function hasContact(email,phone){ return Boolean(normalizeEmail(email)||normalizePhone(phone)); }
function money(value){ const n=Number(value); return Number.isFinite(n)?n:0; }
function makeInternalUuid(){ return crypto.randomUUID(); }
function makeKleaPublicId(role,location){ const roleCode=role==='tenant'?'T':(role==='property'?'P':'L'); const raw=String(location||'KEN').toUpperCase().replace(/[^A-Z0-9]/g,''); const area=(raw||'KEN').slice(0,3).padEnd(3,'X'); const year=String(new Date().getFullYear()).slice(-2); const alphabet='ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; let token=''; for(let i=0;i<6;i++) token+=alphabet[crypto.randomInt(0,alphabet.length)]; return `KD-${roleCode}-${area}-${year}-${token}`; }
async function createUniqueKleaPublicId(role,location,connection=db){ const table=role==='tenant'?'tenants':(role==='property'?'properties':'landlords'); for(let i=0;i<30;i++){ const publicId=makeKleaPublicId(role,location); const [rows]=await connection.query(`SELECT id FROM ${table} WHERE public_id=? LIMIT 1`,[publicId]); if(!rows.length)return publicId; } throw new Error('Could not generate a unique Klea public ID'); }

// ============================================================
// KLEA ACCOUNTING ENGINE — DOUBLE-ENTRY CORE
// All source transactions are posted in the same SQL transaction.
// ============================================================
function accountingEntryNumber(){return `KJ-${new Date().toISOString().slice(0,10).replace(/-/g,'')}-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;}
async function getAccountId(connection,code){const [r]=await connection.query('SELECT id FROM chart_of_accounts WHERE account_code=? AND is_active=1 LIMIT 1',[code]);if(!r.length)throw new Error(`Accounting account ${code} is missing. Run Klea_Phase1_Accounting_Migration.sql first.`);return r[0].id;}
async function insertJournal(connection,{entryDate,description,sourceType,sourceId,revisionNo=1,currency='KES',debitCode,creditCode,amount,propertyId=null,tenantId=null,createdBy=null,reversedEntryId=null}){
  const value=Math.round(Number(amount||0)*100)/100;if(!(value>0))return null;
  const debitAccount=await getAccountId(connection,debitCode),creditAccount=await getAccountId(connection,creditCode);
  const [head]=await connection.query(`INSERT INTO journal_entries(entry_number,entry_date,description,source_type,source_id,revision_no,status,currency,exchange_rate,reversed_entry_id,created_by) VALUES(?,?,?,?,?,?,'posted',?,1,?,?)`,[accountingEntryNumber(),entryDate||new Date().toISOString().slice(0,10),String(description||'Klea transaction').slice(0,500),sourceType,sourceId||null,revisionNo,currency,reversedEntryId,createdBy]);
  await connection.query(`INSERT INTO journal_lines(journal_entry_id,account_id,property_id,tenant_id,description,debit,credit) VALUES(?,?,?,?,?,?,0),(?,?,?,?,?,0,?)`,[head.insertId,debitAccount,propertyId,tenantId,description,value,head.insertId,creditAccount,propertyId,tenantId,description,value]);
  return head.insertId;
}
async function reverseSourceJournal(connection,sourceType,sourceId,reason='Source transaction changed'){
  const [old]=await connection.query(`SELECT * FROM journal_entries WHERE source_type=? AND source_id=? AND status='posted' ORDER BY revision_no DESC,id DESC LIMIT 1 FOR UPDATE`,[sourceType,sourceId]);
  if(!old.length)return null;
  const original=old[0];
  const [lines]=await connection.query('SELECT * FROM journal_lines WHERE journal_entry_id=? ORDER BY id',[original.id]);
  const [rev]=await connection.query(`INSERT INTO journal_entries(entry_number,entry_date,description,source_type,source_id,revision_no,status,currency,exchange_rate,reversed_entry_id,created_by) VALUES(?,?,?,?,?,?,'posted',?,?,?,?)`,[accountingEntryNumber(),new Date().toISOString().slice(0,10),`Reversal: ${String(reason).slice(0,430)}`,'reversal',original.id,1,original.currency,original.exchange_rate,original.id,original.created_by]);
  for(const line of lines){await connection.query(`INSERT INTO journal_lines(journal_entry_id,account_id,property_id,tenant_id,description,debit,credit) VALUES(?,?,?,?,?,?,?)`,[rev.insertId,line.account_id,line.property_id,line.tenant_id,`Reversal of ${original.entry_number}`,Number(line.credit),Number(line.debit)]);}
  await connection.query("UPDATE journal_entries SET status='reversed' WHERE id=?",[original.id]);
  return rev.insertId;
}
async function postSourceJournal(connection,data){
  const [prior]=await connection.query('SELECT COALESCE(MAX(revision_no),0) revision_no FROM journal_entries WHERE source_type=? AND source_id=?',[data.sourceType,data.sourceId]);
  await reverseSourceJournal(connection,data.sourceType,data.sourceId,'Transaction amended');
  return insertJournal(connection,{...data,revisionNo:Number(prior[0]?.revision_no||0)+1});
}
async function allocatePaymentToInvoices(connection,paymentId,tenantId,amount){
  let remaining=Math.round(Number(amount||0)*100)/100;if(remaining<=0)return;
  const [invoices]=await connection.query(`SELECT i.id,i.amount,COALESCE((SELECT SUM(pa.amount) FROM payment_allocations pa WHERE pa.invoice_id=i.id),0) allocated FROM invoices i WHERE i.tenant_id=? AND COALESCE(i.is_deleted,0)=0 AND LOWER(COALESCE(i.status,'sent')) NOT IN ('cancelled','void','draft') ORDER BY COALESCE(i.due_date,i.invoice_date),i.id FOR UPDATE`,[tenantId]);
  for(const invoice of invoices){if(remaining<=0)break;const due=Math.max(0,Math.round((Number(invoice.amount)-Number(invoice.allocated))*100)/100);if(!due)continue;const applied=Math.min(remaining,due);await connection.query('INSERT INTO payment_allocations(payment_id,invoice_id,amount) VALUES(?,?,?)',[paymentId,invoice.id,applied]);remaining=Math.round((remaining-applied)*100)/100;}
}
async function propertyAndTenantForInvoice(connection,invoiceId){const [r]=await connection.query(`SELECT i.property_id,i.tenant_id FROM invoices i WHERE i.id=? LIMIT 1`,[invoiceId]);return r[0]||{};}
async function allocateTenantUnappliedPayments(connection,tenantId,invoiceId,invoiceAmount){
  const [already]=await connection.query('SELECT COALESCE(SUM(amount),0) allocated FROM payment_allocations WHERE invoice_id=?',[invoiceId]);
  let invoiceRemaining=Math.max(0,Math.round((Number(invoiceAmount)-Number(already[0].allocated))*100)/100);if(invoiceRemaining<=0)return;
  const [payments]=await connection.query(`SELECT p.id,p.amount,COALESCE(SUM(pa.amount),0) allocated FROM payments p LEFT JOIN payment_allocations pa ON pa.payment_id=p.id WHERE p.tenant_id=? GROUP BY p.id,p.amount,p.payment_date ORDER BY p.payment_date,p.id`,[tenantId]);
  for(const payment of payments){if(invoiceRemaining<=0)break;const unallocated=Math.max(0,Math.round((Number(payment.amount)-Number(payment.allocated))*100)/100);if(!unallocated)continue;const applied=Math.min(invoiceRemaining,unallocated);await connection.query('INSERT INTO payment_allocations(payment_id,invoice_id,amount) VALUES(?,?,?)',[payment.id,invoiceId,applied]);invoiceRemaining=Math.round((invoiceRemaining-applied)*100)/100;}
}



// ============================================================
// LANDLORDS API
// ============================================================
app.get('/api/landlords',async(req,res)=>{try{const[rows]=await db.query(`SELECT id,public_id,internal_uuid,name,email,phone,created_at FROM landlords ORDER BY id DESC`);res.json(rows);}catch(e){res.status(500).json({message:'Failed to fetch landlords',error:e.message});}});
app.get('/api/landlords/by-email',async(req,res)=>{try{const email=normalizeEmail(req.query.email),phone=normalizePhone(req.query.phone||req.query.contact);if(!email&&!phone)return res.status(400).json({message:'Email or phone number is required'});const[rows]=await db.query(`SELECT id,public_id,internal_uuid,name,email,phone,created_at FROM landlords WHERE (? IS NOT NULL AND LOWER(email)=?) OR (? IS NOT NULL AND phone=?) LIMIT 1`,[email,email,phone,phone]);if(!rows.length)return res.status(404).json({message:'Landlord not found'});res.json(rows[0]);}catch(e){res.status(500).json({message:'Failed to fetch landlord',error:e.message});}});
app.post('/api/landlords',async(req,res)=>{try{const name=String(req.body.name||'').trim(),email=normalizeEmail(req.body.email),phone=normalizePhone(req.body.phone);if(!name||!hasContact(email,phone))return res.status(400).json({message:'Landlord name and phone or email are required'});const[dupe]=await db.query(`SELECT id FROM landlords WHERE (? IS NOT NULL AND phone=?) OR (? IS NOT NULL AND LOWER(email)=?) LIMIT 1`,[phone,phone,email,email]);if(dupe.length)return res.status(409).json({message:'A user with this phone or email already exists.',code:'CONTACT_ALREADY_EXISTS'});const publicId=await createUniqueKleaPublicId('landlord',req.body.location||'KEN');const[r]=await db.query(`INSERT INTO landlords(name,email,phone,internal_uuid,public_id) VALUES(?,?,?,?,?)`,[name,email,phone,makeInternalUuid(),publicId]);const[rows]=await db.query(`SELECT id,public_id,internal_uuid,name,email,phone,created_at FROM landlords WHERE id=?`,[r.insertId]);res.status(201).json({message:'Landlord created successfully',landlord:rows[0]});}catch(e){res.status(e.code==='ER_DUP_ENTRY'?409:500).json({message:e.code==='ER_DUP_ENTRY'?'A user with this phone or email already exists.':'Failed to create landlord',error:e.message});}});
app.put('/api/landlords/:id',async(req,res)=>{try{const name=String(req.body.name||'').trim(),email=normalizeEmail(req.body.email),phone=normalizePhone(req.body.phone);if(!name||!hasContact(email,phone))return res.status(400).json({message:'Landlord name and phone or email are required'});const[dupe]=await db.query(`SELECT id FROM landlords WHERE id<>? AND ((? IS NOT NULL AND phone=?) OR (? IS NOT NULL AND LOWER(email)=?)) LIMIT 1`,[req.params.id,phone,phone,email,email]);if(dupe.length)return res.status(409).json({message:'Another landlord already uses this phone or email'});const[r]=await db.query(`UPDATE landlords SET name=?,email=?,phone=? WHERE id=?`,[name,email,phone,req.params.id]);if(!r.affectedRows)return res.status(404).json({message:'Landlord not found'});const[rows]=await db.query(`SELECT id,public_id,internal_uuid,name,email,phone,created_at FROM landlords WHERE id=?`,[req.params.id]);res.json({message:'Landlord updated successfully',landlord:rows[0]});}catch(e){res.status(500).json({message:'Failed to update landlord',error:e.message});}});
app.get('/api/identity/by-contact',async(req,res)=>{try{const email=normalizeEmail(req.query.email),phone=normalizePhone(req.query.phone);if(!email&&!phone)return res.status(400).json({message:'Email or phone is required'});const[l]=await db.query(`SELECT id,public_id,name,email,phone,'landlord' AS role FROM landlords WHERE (? IS NOT NULL AND LOWER(email)=?) OR (? IS NOT NULL AND phone=?) LIMIT 1`,[email,email,phone,phone]);if(l.length)return res.json(l[0]);const[t]=await db.query(`SELECT id,public_id,name,email,phone,'tenant' AS role FROM tenants WHERE (? IS NOT NULL AND LOWER(email)=?) OR (? IS NOT NULL AND phone=?) LIMIT 1`,[email,email,phone,phone]);if(t.length)return res.json(t[0]);res.status(404).json({message:'No user found for that contact'});}catch(e){res.status(500).json({message:'Identity lookup failed',error:e.message});}});


// ============================================================
// PROPERTIES API
// ============================================================
function propertySql(where=''){return `SELECT p.id,p.public_id,p.internal_uuid,p.name,p.location,p.image,p.landlord_id,p.payment_method,p.payment_account,p.management_fee_type,p.management_fee_value,l.public_id AS landlord_public_id,l.name AS landlord_name,l.email AS landlord_email,l.phone AS landlord_phone,COALESCE((SELECT SUM(u.monthly_rate) FROM units u WHERE u.property_id=p.id AND LOWER(COALESCE(u.status,''))='occupied'),0) AS expected_rent,COALESCE((SELECT SUM(pay.amount) FROM payments pay JOIN tenants tt ON pay.tenant_id=tt.id JOIN units uu ON tt.unit_id=uu.id WHERE uu.property_id=p.id AND pay.payment_date >= DATE_FORMAT(CURDATE(),'%Y-%m-01') AND pay.payment_date < DATE_ADD(DATE_FORMAT(CURDATE(),'%Y-%m-01'),INTERVAL 1 MONTH)),0) AS amount_collected FROM properties p LEFT JOIN landlords l ON p.landlord_id=l.id ${where}`;}
app.get('/api/properties',async(req,res)=>{try{const[rows]=await db.query(propertySql('WHERE p.is_deleted=0 ORDER BY p.id DESC'));res.json(rows.map(r=>({...r,expected_rent:money(r.expected_rent),amount_collected:money(r.amount_collected),not_collected:Math.max(0,money(r.expected_rent)-money(r.amount_collected))})));}catch(e){res.status(500).json({message:'Failed to fetch properties',error:e.message});}});
app.get('/api/properties/:id',async(req,res)=>{try{const[rows]=await db.query(propertySql('WHERE p.id=? AND p.is_deleted=0'),[req.params.id]);if(!rows.length)return res.status(404).json({message:'Property not found'});const r=rows[0];r.expected_rent=money(r.expected_rent);r.amount_collected=money(r.amount_collected);r.not_collected=Math.max(0,r.expected_rent-r.amount_collected);res.json(r);}catch(e){res.status(500).json({message:'Failed to fetch property',error:e.message});}});
app.post('/api/properties',async(req,res)=>{const c=await db.getConnection();try{const name=String(req.body.name||'').trim(),location=String(req.body.location||'').trim(),landlordName=String(req.body.landlord_name||req.body.landlord||'').trim(),email=normalizeEmail(req.body.landlord_email||req.body.landlordEmail),phone=normalizePhone(req.body.landlord_phone||req.body.landlordPhone);if(!name||!location)return res.status(400).json({message:'Property name and location are required'});if(!landlordName)return res.status(400).json({message:'Landlord name is required'});if(!phone&&!email)return res.status(400).json({message:'Landlord phone or email is required'});await c.beginTransaction();let landlordId=req.body.landlord_id||null;if(landlordId){const[x]=await c.query('SELECT id FROM landlords WHERE id=? LIMIT 1',[landlordId]);if(!x.length){await c.rollback();return res.status(404).json({message:'Specified landlord was not found'});}}else{const[x]=await c.query(`SELECT id FROM landlords WHERE (? IS NOT NULL AND phone=?) OR (? IS NOT NULL AND LOWER(email)=?) LIMIT 1`,[phone,phone,email,email]);if(x.length){await c.rollback();return res.status(409).json({message:'A user with this phone or email already exists.',code:'CONTACT_ALREADY_EXISTS'});}const lp=await createUniqueKleaPublicId('landlord',location,c);const[rLandlord]=await c.query(`INSERT INTO landlords(name,email,phone,internal_uuid,public_id) VALUES(?,?,?,?,?)`,[landlordName,email,phone,makeInternalUuid(),lp]);landlordId=rLandlord.insertId;}const pp=await createUniqueKleaPublicId('property',location,c);const method=String(req.body.payment_method||'Paybill');const account=String(req.body.payment_account||'').trim()||null;const feeType=['fixed','percentage','per_unit','airbnb_percentage'].includes(String(req.body.management_fee_type||'per_unit').toLowerCase())?String(req.body.management_fee_type).toLowerCase():'per_unit';const feeValue=money(req.body.management_fee_value);const[rProp]=await c.query(`INSERT INTO properties(landlord_id,name,location,image,public_id,internal_uuid,payment_method,payment_account,management_fee_type,management_fee_value) VALUES(?,?,?,?,?,?,?,?,?,?)`,[landlordId,name,location,req.body.image||null,pp,makeInternalUuid(),method,account,feeType,feeValue]);const u=req.body.utilities||{};const electricity=money(u.electricity),water=money(u.water),security=money(u.security),internet=money(u.internet),cleaning=money(u.cleaning),trash=money(u.trash),loanAmount=money(u.loan_amount??u.loanAmount);const monthlyTotal=electricity+water+security+internet+cleaning+trash+loanAmount;await c.query(`INSERT INTO utilities(property_id,electricity,water,security,internet,cleaning,trash,loan_amount,monthly_total,cleared) VALUES(?,?,?,?,?,?,?,?,?,?)`,[rProp.insertId,electricity,water,security,internet,cleaning,trash,loanAmount,monthlyTotal,false]);await c.commit();const[rows]=await db.query(propertySql('WHERE p.id=?'),[rProp.insertId]);const property=rows[0];property.expected_rent=money(property.expected_rent);property.amount_collected=money(property.amount_collected);property.not_collected=Math.max(0,property.expected_rent-property.amount_collected);res.status(201).json({message:'Property and landlord created successfully',property});}catch(e){try{await c.rollback();}catch(_){}res.status(e.code==='ER_DUP_ENTRY'?409:500).json({message:e.code==='ER_DUP_ENTRY'?'A user with this phone or email already exists.':'Failed to create property',error:e.message});}finally{c.release();}});
app.put('/api/properties/:id',async(req,res)=>{const c=await db.getConnection();try{const id=req.params.id,name=String(req.body.name||'').trim(),location=String(req.body.location||'').trim();if(!name||!location)return res.status(400).json({message:'Property name and location are required'});const[old]=await c.query('SELECT landlord_id,image,payment_method,payment_account,management_fee_type,management_fee_value FROM properties WHERE id=?',[id]);if(!old.length)return res.status(404).json({message:'Property not found'});const method=String(req.body.payment_method ?? old[0].payment_method ?? 'Paybill'),account=String(req.body.payment_account ?? old[0].payment_account ?? '').trim()||null,feeType=['fixed','percentage','per_unit','airbnb_percentage'].includes(String(req.body.management_fee_type ?? old[0].management_fee_type ?? 'per_unit').toLowerCase())?String(req.body.management_fee_type ?? old[0].management_fee_type ?? 'per_unit').toLowerCase():'per_unit',feeValue=money(req.body.management_fee_value ?? old[0].management_fee_value ?? 0);await c.beginTransaction();await c.query(`UPDATE properties SET name=?,location=?,landlord_id=?,image=?,payment_method=?,payment_account=?,management_fee_type=?,management_fee_value=? WHERE id=?`,[name,location,req.body.landlord_id||old[0].landlord_id,req.body.image ?? old[0].image ?? null,method,account,feeType,feeValue,id]);if(req.body.utilities){const u=req.body.utilities;const electricity=money(u.electricity),water=money(u.water),security=money(u.security),internet=money(u.internet),cleaning=money(u.cleaning),trash=money(u.trash),loanAmount=money(u.loan_amount??u.loanAmount),monthlyTotal=electricity+water+security+internet+cleaning+trash+loanAmount;const[existing]=await c.query('SELECT id FROM utilities WHERE property_id=? LIMIT 1',[id]);if(existing.length)await c.query(`UPDATE utilities SET electricity=?,water=?,security=?,internet=?,cleaning=?,trash=?,loan_amount=?,monthly_total=? WHERE id=?`,[electricity,water,security,internet,cleaning,trash,loanAmount,monthlyTotal,existing[0].id]);else await c.query(`INSERT INTO utilities(property_id,electricity,water,security,internet,cleaning,trash,loan_amount,monthly_total,cleared) VALUES(?,?,?,?,?,?,?,?,?,?)`,[id,electricity,water,security,internet,cleaning,trash,loanAmount,monthlyTotal,false]);}await c.commit();const[rows]=await db.query(propertySql('WHERE p.id=?'),[id]);const property=rows[0];property.expected_rent=money(property.expected_rent);property.amount_collected=money(property.amount_collected);property.not_collected=Math.max(0,property.expected_rent-property.amount_collected);res.json({message:'Property updated successfully',property});}catch(e){try{await c.rollback();}catch(_){}res.status(500).json({message:'Failed to update property',error:e.message});}finally{c.release();}});


// ============================================================
// UNITS API
// ============================================================

// GET all units
app.get("/api/units", async (req, res) => {
    try {
        const [rows] = await db.query(`
            SELECT
                u.id,
                u.property_id,
                u.unit_code,
                u.unit_type,
                u.monthly_rate,
                u.status,
                p.name AS complex,
                p.public_id AS property_public_id
            FROM units u
            LEFT JOIN properties p
                ON u.property_id = p.id
            WHERE u.is_deleted=0 AND COALESCE(p.is_deleted,0)=0
            ORDER BY u.id DESC
        `);

        res.json(
            rows.map(u => ({
                id: u.id,
                code: u.unit_code,
                complex: u.complex,
                type: u.unit_type,
                rate: Number(u.monthly_rate),
                status: u.status,
                property_id: u.property_id,
                property_public_id: u.property_public_id
            }))
        );

    } catch (error) {
        console.error("GET units error:", error.message);

        res.status(500).json({
            message: "Failed to fetch units",
            error: error.message
        });
    }
});


// CREATE unit
app.post("/api/units", async (req, res) => {
    try {
        const {
            code,
            complex,
            type,
            rate,
            status,
            property_id
        } = req.body;

        if (!code || !type) {
            return res.status(400).json({
                message: "Unit code and unit type are required"
            });
        }

        let finalPropertyId = property_id;

        if (!finalPropertyId && complex) {
            const [properties] = await db.query(
                `
                SELECT id
                FROM properties
                WHERE name = ?
                LIMIT 1
                `,
                [complex]
            );

            if (properties.length === 0) {
                return res.status(404).json({
                    message: "Property complex was not found"
                });
            }

            finalPropertyId = properties[0].id;
        }

        if (!finalPropertyId) {
            return res.status(400).json({
                message: "Property is required"
            });
        }

        const [result] = await db.query(
            `
            INSERT INTO units
                (property_id, unit_code, unit_type, monthly_rate, status)
            VALUES
                (?, ?, ?, ?, ?)
            `,
            [
                finalPropertyId,
                code.trim(),
                type,
                Number(rate || 0),
                status || "Vacant"
            ]
        );

        const [rows] = await db.query(
            `
            SELECT
                u.id,
                u.property_id,
                u.unit_code,
                u.unit_type,
                u.monthly_rate,
                u.status,
                p.name AS complex,
                p.public_id AS property_public_id
            FROM units u
            LEFT JOIN properties p
                ON u.property_id = p.id
            WHERE u.id = ?
            `,
            [result.insertId]
        );

        const u = rows[0];

        res.status(201).json({
            message: "Unit created successfully",
            unit: {
                id: u.id,
                code: u.unit_code,
                complex: u.complex,
                type: u.unit_type,
                rate: Number(u.monthly_rate),
                status: u.status,
                property_id: u.property_id,
                property_public_id: u.property_public_id
            }
        });

    } catch (error) {
        console.error("POST unit error:", error.message);

        res.status(500).json({
            message: "Failed to create unit",
            error: error.message
        });
    }
});


// UPDATE unit
app.put("/api/units/:id", async (req, res) => {
    try {
        const { id } = req.params;

        const {
            code,
            complex,
            type,
            rate,
            status,
            property_id
        } = req.body;

        let finalPropertyId = property_id;

        if (!finalPropertyId && complex) {
            const [properties] = await db.query(
                `
                SELECT id
                FROM properties
                WHERE name = ?
                LIMIT 1
                `,
                [complex]
            );

            if (properties.length === 0) {
                return res.status(404).json({
                    message: "Property complex was not found"
                });
            }

            finalPropertyId = properties[0].id;
        }

        const [result] = await db.query(
            `
            UPDATE units
            SET
                property_id = ?,
                unit_code = ?,
                unit_type = ?,
                monthly_rate = ?,
                status = ?
            WHERE id = ?
            `,
            [
                finalPropertyId,
                code,
                type,
                Number(rate || 0),
                status || "Vacant",
                id
            ]
        );

        if (result.affectedRows === 0) {
            return res.status(404).json({
                message: "Unit not found"
            });
        }

        res.json({
            message: "Unit updated successfully"
        });

    } catch (error) {
        console.error("PUT unit error:", error.message);

        res.status(500).json({
            message: "Failed to update unit",
            error: error.message
        });
    }
});


// DELETE unit
app.delete("/api/units/:id", async (req, res) => {
    try {
        const [result] = await db.query(
            "DELETE FROM units WHERE id = ?",
            [req.params.id]
        );

        if (result.affectedRows === 0) {
            return res.status(404).json({
                message: "Unit not found"
            });
        }

        res.json({
            message: "Unit deleted successfully"
        });

    } catch (error) {
        console.error("DELETE unit error:", error.message);

        res.status(500).json({
            message: "Failed to delete unit",
            error: error.message
        });
    }
});


// ============================================================
// TENANTS API
// ============================================================

// GET all tenants
app.get("/api/tenants", async (req, res) => {
    try {
        const [rows] = await db.query(`
            SELECT
                t.id,
                t.public_id,
                t.internal_uuid,
                t.name,
                t.email,
                t.phone,
                t.phone AS tenant_phone,
                t.deposit,
                t.wallet_balance,
                t.balance,
                t.arrears,
                t.status,
                t.unit_id,
                u.unit_code,
                u.unit_type,
                u.monthly_rate,
                p.name AS property_name
            FROM tenants t
            LEFT JOIN units u
                ON t.unit_id = u.id
            LEFT JOIN properties p
                ON u.property_id = p.id
            WHERE t.is_deleted=0 AND COALESCE(u.is_deleted,0)=0 AND COALESCE(p.is_deleted,0)=0
            ORDER BY t.id DESC
        `);

        res.json(
            rows.map(t => ({
                id: t.id,
                public_id: t.public_id,
                publicId: t.public_id,
                internal_uuid: t.internal_uuid,
                name: t.name,
                email: t.email,
                phone: t.phone,
                tenantPhone: t.phone,
                unitCode: t.unit_code,
                unit_id: t.unit_id,
                propertyName: t.property_name,
                unitType: t.unit_type,
                rate: Number(t.monthly_rate || 0),
                balance: Number(t.balance || 0),
                arrears: Number(t.arrears || 0),
                depositHeld: Number(t.deposit || 0),
                walletBalance: Number(t.wallet_balance || 0),
                status: t.status
            }))
        );

    } catch (error) {
        console.error("GET tenants error:", error.message);

        res.status(500).json({
            message: "Failed to fetch tenants",
            error: error.message
        });
    }
});


// TENANT PORTAL VERIFICATION
app.get("/api/tenants/verify", async (req, res) => {
    try {
        const email = normalizeEmail(req.query.email);
        const phone = normalizePhone(req.query.phone);
        const contact = normalizeEmail(req.query.contact);
        const value = contact || email || phone;

        if (!value) {
            return res.status(400).json({
                message: "Email or phone number is required"
            });
        }

        const [rows] = await db.query(
            `
            SELECT
                t.id,
                t.public_id,
                t.internal_uuid,
                t.name,
                t.email,
                t.phone,
                t.phone AS tenant_phone,
                t.deposit,
                t.wallet_balance,
                t.balance,
                t.arrears,
                t.status,
                t.unit_id,
                u.unit_code,
                u.unit_type,
                u.monthly_rate,
                p.name AS property_name
            FROM tenants t
            LEFT JOIN units u
                ON t.unit_id = u.id
            LEFT JOIN properties p
                ON u.property_id = p.id
            WHERE LOWER(COALESCE(t.email, '')) = ?
               OR COALESCE(t.phone, '') = ?
            LIMIT 1
            `,
            [value.toLowerCase(), value]
        );

        if (rows.length === 0) {
            return res.status(404).json({
                message: "Tenant email or phone number not found"
            });
        }

        const tenant = rows[0];
        const [invoices] = await db.query(`SELECT i.public_id,i.invoice_type,i.item_description,i.amount,i.note,i.invoice_date,i.due_date,i.status FROM invoices i WHERE i.tenant_id=? ORDER BY i.invoice_date DESC,i.id DESC`, [tenant.id]);
        const [payments] = await db.query(`SELECT id,amount,payment_method,payment_date FROM payments WHERE tenant_id=? ORDER BY payment_date DESC,id DESC`, [tenant.id]);
        res.json({ ...tenant, invoices, payments });

    } catch (error) {
        console.error("Tenant verification error:", error.message);

        res.status(500).json({
            message: "Tenant verification failed",
            error: error.message
        });
    }
});


// CREATE tenant
app.post('/api/tenants',async(req,res)=>{try{const{name,email,phone,unitCode,unit_id,depositHeld,balance,arrears}=req.body;const tenantEmail=normalizeEmail(email),tenantPhone=normalizePhone(phone);if(!name||!hasContact(tenantEmail,tenantPhone))return res.status(400).json({message:'Tenant name and phone or email are required'});const[dupe]=await db.query(`SELECT id FROM tenants WHERE (? IS NOT NULL AND phone=?) OR (? IS NOT NULL AND LOWER(email)=?) LIMIT 1`,[tenantPhone,tenantPhone,tenantEmail,tenantEmail]);if(dupe.length)return res.status(409).json({message:'A tenant with this email or phone number already exists',code:'CONTACT_ALREADY_EXISTS'});let finalUnitId=unit_id;if(!finalUnitId&&unitCode){const[u]=await db.query('SELECT id FROM units WHERE unit_code=? LIMIT 1',[unitCode]);if(!u.length)return res.status(404).json({message:'Assigned unit was not found'});finalUnitId=u[0].id;}let location='KEN';if(finalUnitId){const[l]=await db.query(`SELECT p.location FROM units u JOIN properties p ON u.property_id=p.id WHERE u.id=?`,[finalUnitId]);if(l.length)location=l[0].location;}const publicId=await createUniqueKleaPublicId('tenant',location);const[r]=await db.query(`INSERT INTO tenants(unit_id,name,email,phone,deposit,wallet_balance,balance,arrears,status,internal_uuid,public_id) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,[finalUnitId||null,String(name).trim(),tenantEmail,tenantPhone,money(depositHeld),0,money(balance),money(arrears),'Active',makeInternalUuid(),publicId]);if(finalUnitId)await db.query(`UPDATE units SET status='Occupied' WHERE id=?`,[finalUnitId]);const[rows]=await db.query(`SELECT id,public_id,internal_uuid,name,email,phone,unit_id,status FROM tenants WHERE id=?`,[r.insertId]);res.status(201).json({message:'Tenant created successfully',tenant_id:r.insertId,tenant:rows[0]});}catch(e){res.status(e.code==='ER_DUP_ENTRY'?409:500).json({message:e.code==='ER_DUP_ENTRY'?'A tenant with this email or phone number already exists':'Failed to create tenant',error:e.message});}});

// UPDATE tenant
app.put('/api/tenants/:id',async(req,res)=>{try{const id=req.params.id,{name,email,phone,unitCode,unit_id,depositHeld,balance,arrears}=req.body;const tenantEmail=normalizeEmail(email),tenantPhone=normalizePhone(phone);if(!name||!hasContact(tenantEmail,tenantPhone))return res.status(400).json({message:'Tenant name and phone or email are required'});const[dupe]=await db.query(`SELECT id FROM tenants WHERE id<>? AND ((? IS NOT NULL AND phone=?) OR (? IS NOT NULL AND LOWER(email)=?)) LIMIT 1`,[id,tenantPhone,tenantPhone,tenantEmail,tenantEmail]);if(dupe.length)return res.status(409).json({message:'Another tenant already uses this email or phone number'});const[old]=await db.query('SELECT unit_id FROM tenants WHERE id=?',[id]);if(!old.length)return res.status(404).json({message:'Tenant not found'});let finalUnitId=unit_id;if(!finalUnitId&&unitCode){const[u]=await db.query('SELECT id FROM units WHERE unit_code=? LIMIT 1',[unitCode]);if(!u.length)return res.status(404).json({message:'Assigned unit was not found'});finalUnitId=u[0].id;}await db.query(`UPDATE tenants SET unit_id=?,name=?,email=?,phone=?,deposit=?,balance=?,arrears=? WHERE id=?`,[finalUnitId||null,String(name).trim(),tenantEmail,tenantPhone,money(depositHeld),money(balance),money(arrears),id]);if(old[0].unit_id&&String(old[0].unit_id)!==String(finalUnitId||''))await db.query(`UPDATE units SET status='Vacant' WHERE id=? AND NOT EXISTS(SELECT 1 FROM tenants WHERE unit_id=? AND id<>?)`,[old[0].unit_id,old[0].unit_id,id]);if(finalUnitId)await db.query(`UPDATE units SET status='Occupied' WHERE id=?`,[finalUnitId]);res.json({message:'Tenant updated successfully'});}catch(e){res.status(500).json({message:'Failed to update tenant',error:e.message});}});

// SHIFT TENANT: preserve tenant identity and history, change only current unit.
app.post('/api/tenants/:id/shift',async(req,res)=>{const c=await db.getConnection();try{const id=req.params.id,toUnitId=req.body.to_unit_id||req.body.unit_id;if(!toUnitId)return res.status(400).json({message:'A destination unit is required'});await c.beginTransaction();const[t]=await c.query('SELECT id,unit_id FROM tenants WHERE id=? FOR UPDATE',[id]);if(!t.length){await c.rollback();return res.status(404).json({message:'Tenant not found'});}const[u]=await c.query(`SELECT id,property_id,status FROM units WHERE id=? FOR UPDATE`,[toUnitId]);if(!u.length){await c.rollback();return res.status(404).json({message:'Destination unit not found'});}if(String(u[0].status).toLowerCase()==='occupied' && String(t[0].unit_id)!==String(toUnitId)){await c.rollback();return res.status(409).json({message:'Destination unit is already occupied'});}await c.query(`UPDATE tenants SET unit_id=? WHERE id=?`,[toUnitId,id]);if(t[0].unit_id)await c.query(`UPDATE units SET status='Vacant' WHERE id=?`,[t[0].unit_id]);await c.query(`UPDATE units SET status='Occupied' WHERE id=?`,[toUnitId]);await c.query(`INSERT INTO tenant_transfers(internal_uuid,tenant_id,from_unit_id,to_unit_id,transfer_date,reason) VALUES(?,?,?,?,NOW(),?)`,[makeInternalUuid(),id,t[0].unit_id||null,toUnitId,String(req.body.reason||'Tenant shifted')]);await c.commit();res.json({message:'Tenant shifted successfully',tenant_id:id,unit_id:toUnitId});}catch(e){try{await c.rollback();}catch(_){}res.status(500).json({message:'Failed to shift tenant',error:e.message});}finally{c.release();}});

// DELETE tenant
app.delete("/api/tenants/:id", async (req, res) => {
    try {
        const [result] = await db.query(
            "DELETE FROM tenants WHERE id = ?",
            [req.params.id]
        );

        if (result.affectedRows === 0) {
            return res.status(404).json({
                message: "Tenant not found"
            });
        }

        res.json({
            message: "Tenant deleted successfully"
        });

    } catch (error) {
        console.error("DELETE tenant error:", error.message);

        res.status(500).json({
            message: "Failed to delete tenant",
            error: error.message
        });
    }
});


// ============================================================
// UTILITIES API
// ============================================================

// GET utilities
app.get("/api/utilities", async (req, res) => {
    try {
        const [rows] = await db.query(`
            SELECT
                u.id,
                u.property_id,
                p.public_id AS property_public_id,
                p.name AS property_name,
                u.electricity,
                u.water,
                u.security,
                u.internet,
                u.cleaning,
                u.trash,
                u.loan_amount,
                u.monthly_total,
                u.cleared
            FROM utilities u
            LEFT JOIN properties p
                ON u.property_id = p.id
            ORDER BY u.id DESC
        `);

        res.json(
            rows.map(u => ({
                id: u.id,
                propertyName: u.property_name,
                property_id: u.property_id,
                propertyPublicId: u.property_public_id,
                electricity: Number(u.electricity || 0),
                water: Number(u.water || 0),
                security: Number(u.security || 0),
                internet: Number(u.internet || 0),
                cleaning: Number(u.cleaning || 0),
                trash: Number(u.trash || 0),
                loanAmount: Number(u.loan_amount || 0),
                monthlyTotal: Number(u.monthly_total ?? (Number(u.electricity||0)+Number(u.water||0)+Number(u.security||0)+Number(u.internet||0)+Number(u.cleaning||0)+Number(u.trash||0)+Number(u.loan_amount||0))),
                cleared: Boolean(u.cleared)
            }))
        );

    } catch (error) {
        console.error("GET utilities error:", error.message);

        res.status(500).json({
            message: "Failed to fetch utilities",
            error: error.message
        });
    }
});


// CREATE utility record
app.post("/api/utilities", async (req, res) => {
    try {
        const {
            propertyName,
            property_id,
            electricity,
            water,
            security,
            internet,
            cleaning,
            trash,
            loanAmount,
            loan_amount,
            cleared
        } = req.body;

        let finalPropertyId = property_id;

        if (!finalPropertyId && propertyName) {
            const [properties] = await db.query(
                `
                SELECT id
                FROM properties
                WHERE name = ?
                LIMIT 1
                `,
                [propertyName]
            );

            if (properties.length === 0) {
                return res.status(404).json({
                    message: "Property was not found"
                });
            }

            finalPropertyId = properties[0].id;
        }

        if (!finalPropertyId) {
            return res.status(400).json({
                message: "Property is required"
            });
        }

        const [existing] = await db.query(
            `
            SELECT id
            FROM utilities
            WHERE property_id = ?
            `,
            [finalPropertyId]
        );

        if (existing.length > 0) {
            return res.status(409).json({
                message: "A utilities record already exists for this property"
            });
        }

        const [result] = await db.query(
            `
            INSERT INTO utilities
                (property_id,electricity,water,security,internet,cleaning,trash,loan_amount,monthly_total,cleared)
            VALUES
                (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            `,
            [
                finalPropertyId,
                Number(electricity || 0),
                Number(water || 0),
                Number(security || 0),
                Number(internet || 0),
                Number(cleaning || 0),
                Number(trash || 0),
                Number(loanAmount ?? loan_amount ?? 0),
                Number(electricity||0)+Number(water||0)+Number(security||0)+Number(internet||0)+Number(cleaning||0)+Number(trash||0)+Number(loanAmount ?? loan_amount ?? 0),
                Boolean(cleared)
            ]
        );

        res.status(201).json({
            message: "Utilities record created successfully",
            id: result.insertId
        });

    } catch (error) {
        console.error("POST utilities error:", error.message);

        res.status(500).json({
            message: "Failed to create utilities record",
            error: error.message
        });
    }
});


// UPDATE utilities
app.put("/api/utilities/:id", async (req, res) => {
    try {
        const { id } = req.params;

        const {
            property_id,
            propertyName,
            electricity,
            water,
            security,
            internet,
            cleaning,
            trash,
            loanAmount,
            loan_amount,
            cleared
        } = req.body;

        let finalPropertyId = property_id;

        if (!finalPropertyId && propertyName) {
            const [properties] = await db.query(
                `
                SELECT id
                FROM properties
                WHERE name = ?
                LIMIT 1
                `,
                [propertyName]
            );

            if (properties.length === 0) {
                return res.status(404).json({
                    message: "Property was not found"
                });
            }

            finalPropertyId = properties[0].id;
        }

        const [result] = await db.query(
            `
            UPDATE utilities
            SET
                property_id = ?,
                electricity = ?,
                water = ?,
                security = ?,
                internet = ?,
                cleaning = ?,
                trash = ?,
                loan_amount = ?,
                monthly_total = ?,
                cleared = ?
            WHERE id = ?
            `,
            [
                finalPropertyId,
                Number(electricity || 0),
                Number(water || 0),
                Number(security || 0),
                Number(internet || 0),
                Number(cleaning || 0),
                Number(trash || 0),
                Number(loanAmount ?? loan_amount ?? 0),
                Number(electricity||0)+Number(water||0)+Number(security||0)+Number(internet||0)+Number(cleaning||0)+Number(trash||0)+Number(loanAmount||0),
                Boolean(cleared),
                id
            ]
        );

        if (result.affectedRows === 0) {
            return res.status(404).json({
                message: "Utilities record not found"
            });
        }

        res.json({
            message: "Utilities record updated successfully"
        });

    } catch (error) {
        console.error("PUT utilities error:", error.message);

        res.status(500).json({
            message: "Failed to update utilities",
            error: error.message
        });
    }
});


// DELETE utilities
app.delete("/api/utilities/:id", async (req, res) => {
    try {
        const [result] = await db.query(
            "DELETE FROM utilities WHERE id = ?",
            [req.params.id]
        );

        if (result.affectedRows === 0) {
            return res.status(404).json({
                message: "Utilities record not found"
            });
        }

        res.json({
            message: "Utilities record deleted successfully"
        });

    } catch (error) {
        console.error("DELETE utilities error:", error.message);

        res.status(500).json({
            message: "Failed to delete utilities record",
            error: error.message
        });
    }
});


// ============================================================
// PAYMENTS API
// ============================================================

// GET payments
app.get("/api/payments", async (req, res) => {
    try {
        const [rows] = await db.query(`
            SELECT
                p.id,
                p.tenant_id,
                t.public_id AS tenant_public_id,
                p.id AS payment_id,
                t.name AS tenant_name,
                t.email,
                p.amount,
                p.payment_method,
                p.payment_date
            FROM payments p
            LEFT JOIN tenants t
                ON p.tenant_id = t.id
            ORDER BY p.payment_date DESC, p.id DESC
        `);

        res.json(
            rows.map(p => ({
                id: p.id,
                public_id: `PAY-${p.id}`,
                tenant_public_id: p.tenant_public_id,
                tenant_id: p.tenant_id,
                email: p.email,
                tenantName: p.tenant_name,
                amount: Number(p.amount),
                method: p.payment_method,
                timestamp: p.payment_date
            }))
        );

    } catch (error) {
        console.error("GET payments error:", error.message);

        res.status(500).json({
            message: "Failed to fetch payments",
            error: error.message
        });
    }
});


// CREATE payment — persist payment, invoice allocations and balanced journal together.
app.post("/api/payments", async (req, res) => {
    const c=await db.getConnection();
    try {
        const {email,phone,tenant_id,amount,method,payment_date}=req.body;
        const value=Math.round(Number(amount||0)*100)/100;
        if(!(value>0))return res.status(400).json({message:"A valid payment amount is required"});
        await c.beginTransaction();
        let tenantId=tenant_id||null;
        if(!tenantId&&(email||phone)){
            const e=normalizeEmail(email), variants=phoneVariants(phone);
            const clauses=[],params=[];if(e){clauses.push('LOWER(email)=?');params.push(e);}if(variants.length){clauses.push(`phone IN (${variants.map(()=>'?').join(',')})`);params.push(...variants);}
            const [matches]=await c.query(`SELECT id,unit_id FROM tenants WHERE (${clauses.join(' OR ')}) AND COALESCE(is_deleted,0)=0 LIMIT 2`,params);
            if(matches.length!==1){await c.rollback();return res.status(matches.length?409:404).json({message:matches.length?'Contact matches more than one tenant. Select the tenant record explicitly.':'Tenant with this contact was not found.'});}
            tenantId=matches[0].id;
        }
        if(!tenantId){await c.rollback();return res.status(400).json({message:'Tenant is required'});}
        const [tenantRows]=await c.query(`SELECT t.id,t.unit_id,u.property_id FROM tenants t LEFT JOIN units u ON u.id=t.unit_id WHERE t.id=? AND COALESCE(t.is_deleted,0)=0 LIMIT 1`,[tenantId]);
        if(!tenantRows.length){await c.rollback();return res.status(404).json({message:'Active tenant not found'});}
        const finalMethod=method||'Cash Handle';
        const [result]=await c.query(`INSERT INTO payments(tenant_id,amount,payment_method,payment_date) VALUES(?,?,?,COALESCE(?,NOW()))`,[tenantId,value,finalMethod,payment_date||null]);
        await allocatePaymentToInvoices(c,result.insertId,tenantId,value);
        const methodKey=String(finalMethod).toLowerCase();
        const debitCode=methodKey.includes('mpesa')||methodKey.includes('m-pesa')?'1010':(methodKey.includes('bank')?'1020':'1000');
        await postSourceJournal(c,{entryDate:payment_date||new Date().toISOString().slice(0,10),description:`Tenant payment ${result.insertId} — ${finalMethod}`,sourceType:'payment',sourceId:result.insertId,debitCode,creditCode:'1100',amount:value,propertyId:tenantRows[0].property_id||null,tenantId:Number(tenantId)});
        await c.commit();
        res.status(201).json({message:'Payment recorded, allocated and posted to accounting successfully',payment_id:result.insertId});
    }catch(error){try{await c.rollback();}catch(_){}console.error('POST payment/accounting error:',error.message);res.status(500).json({message:'Failed to record payment and accounting entry',error:process.env.NODE_ENV==='development'?error.message:undefined});}
    finally{c.release();}
});

// UPDATE payment — reverse prior posting and re-post the amended transaction.
app.put("/api/payments/:id", async (req,res)=>{
 const c=await db.getConnection();try{
  const value=Math.round(Number(req.body.amount||0)*100)/100;if(!(value>0))return res.status(400).json({message:'A valid payment amount is required'});
  await c.beginTransaction();const [old]=await c.query(`SELECT p.*,t.unit_id,u.property_id FROM payments p JOIN tenants t ON t.id=p.tenant_id LEFT JOIN units u ON u.id=t.unit_id WHERE p.id=? FOR UPDATE`,[req.params.id]);if(!old.length){await c.rollback();return res.status(404).json({message:'Payment not found'});}
  const tenantId=Number(req.body.tenant_id||old[0].tenant_id),method=req.body.method||old[0].payment_method,date=req.body.payment_date||old[0].payment_date;
  const [tenant]=await c.query('SELECT t.id,u.property_id FROM tenants t LEFT JOIN units u ON u.id=t.unit_id WHERE t.id=?',[tenantId]);if(!tenant.length){await c.rollback();return res.status(404).json({message:'Tenant not found'});}
  await reverseSourceJournal(c,'payment',Number(req.params.id),'Payment amended');await c.query('DELETE FROM payment_allocations WHERE payment_id=?',[req.params.id]);
  await c.query('UPDATE payments SET tenant_id=?,amount=?,payment_method=?,payment_date=? WHERE id=?',[tenantId,value,method,date,req.params.id]);
  await allocatePaymentToInvoices(c,Number(req.params.id),tenantId,value);
  const mk=String(method).toLowerCase(),debitCode=mk.includes('mpesa')||mk.includes('m-pesa')?'1010':(mk.includes('bank')?'1020':'1000');
  await postSourceJournal(c,{entryDate:date,description:`Tenant payment ${req.params.id} — amended`,sourceType:'payment',sourceId:Number(req.params.id),debitCode,creditCode:'1100',amount:value,propertyId:tenant[0].property_id||null,tenantId});
  await c.commit();res.json({message:'Payment and accounting entry updated successfully'});
 }catch(e){try{await c.rollback();}catch(_){}res.status(500).json({message:'Failed to update payment',error:process.env.NODE_ENV==='development'?e.message:undefined});}finally{c.release();}
});

// DELETE payment — retain an auditable reversing journal entry.
app.delete("/api/payments/:id",async(req,res)=>{const c=await db.getConnection();try{await c.beginTransaction();const [old]=await c.query('SELECT id FROM payments WHERE id=? FOR UPDATE',[req.params.id]);if(!old.length){await c.rollback();return res.status(404).json({message:'Payment not found'});}await reverseSourceJournal(c,'payment',Number(req.params.id),'Payment deleted');await c.query('DELETE FROM payments WHERE id=?',[req.params.id]);await c.commit();res.json({message:'Payment deleted and accounting entry reversed'});}catch(e){try{await c.rollback();}catch(_){}res.status(500).json({message:'Failed to delete payment',error:process.env.NODE_ENV==='development'?e.message:undefined});}finally{c.release();}});

// TENANT PAYMENT HISTORY — email OR phone
app.get("/api/payments/tenant/:contact", async (req, res) => {
    try {
        const contact = decodeURIComponent(req.params.contact || "").trim();

        const [rows] = await db.query(
            `
            SELECT
                p.id,
                p.amount,
                p.payment_method,
                p.payment_date
            FROM payments p
            INNER JOIN tenants t
                ON p.tenant_id = t.id
            WHERE LOWER(COALESCE(t.email, '')) = ?
               OR COALESCE(t.phone, '') = ?
            ORDER BY p.payment_date DESC
            `,
            [contact.toLowerCase(), contact]
        );

        res.json(
            rows.map(p => ({
                id: p.id,
                amount: Number(p.amount),
                method: p.payment_method,
                timestamp: p.payment_date
            }))
        );

    } catch (error) {
        console.error("Payment history error:", error.message);

        res.status(500).json({
            message: "Failed to fetch payment history",
            error: error.message
        });
    }
});


// ============================================================
// COMMUNICATION / MESSAGES API
// ============================================================

// GET messages
// Optional: /api/messages?email=jane@example.com
app.get("/api/messages", async (req, res) => {
    try {
        const email = req.query.email
            ? normalizeEmail(req.query.email)
            : null;

        let query = `
            SELECT
                m.id,
                m.sender,
                m.receiver,
                m.message_text,
                m.message_date,
                m.is_read,
                m.receiver_type,
                m.created_at
            FROM messages m
        `;

        const params = [];

        if (email) {
            query += `
                WHERE LOWER(m.sender) = ?
                   OR LOWER(m.receiver) = ?
            `;

            params.push(email, email);
        }

        query += `
            ORDER BY m.message_date ASC, m.id ASC
        `;

        const [rows] = await db.query(query, params);

        // Get attachments
        const messageIds = rows.map(m => m.id);

        let attachments = [];

        if (messageIds.length > 0) {
            const placeholders = messageIds.map(() => "?").join(",");

            const [attachmentRows] = await db.query(
                `
                SELECT
                    id,
                    message_id,
                    file_name,
                    file_type,
                    file_size,
                    file_data
                FROM message_attachments
                WHERE message_id IN (${placeholders})
                ORDER BY id ASC
                `,
                messageIds
            );

            attachments = attachmentRows;
        }

        res.json(
            rows.map(m => {
                const attachment = attachments.find(
                    a => a.message_id === m.id
                );

                return {
                    id: m.id,
                    sender: m.sender,
                    receiver: m.receiver,
                    text: m.message_text,
                    timestamp: m.message_date,
                    read: Boolean(m.is_read),
                    receiverType: m.receiver_type,
                    attachment: attachment
                        ? {
                            id: attachment.id,
                            name: attachment.file_name,
                            type: attachment.file_type,
                            size: attachment.file_size,
                            dataUrl: attachment.file_data
                        }
                        : null
                };
            })
        );

    } catch (error) {
        console.error("GET messages error:", error.message);

        res.status(500).json({
            message: "Failed to fetch messages",
            error: error.message
        });
    }
});


// SEND message
app.post("/api/messages", async (req, res) => {
    const connection = await db.getConnection();

    try {
        const {
            sender,
            receiver,
            text,
            receiverType,
            attachment
        } = req.body;

        if (!sender || !receiver || !text) {
            connection.release();

            return res.status(400).json({
                message: "Sender, receiver and message text are required"
            });
        }

        await connection.beginTransaction();

        const [result] = await connection.query(
            `
            INSERT INTO messages
                (
                    sender,
                    receiver,
                    message_text,
                    message_date,
                    is_read,
                    receiver_type
                )
            VALUES
                (?, ?, ?, NOW(), ?, ?)
            `,
            [
                sender,
                receiver,
                text.trim(),
                false,
                receiverType || "Tenant"
            ]
        );

        const messageId = result.insertId;

        if (attachment && attachment.dataUrl) {
            await connection.query(
                `
                INSERT INTO message_attachments
                    (
                        message_id,
                        file_name,
                        file_type,
                        file_size,
                        file_data
                    )
                VALUES
                    (?, ?, ?, ?, ?)
                `,
                [
                    messageId,
                    attachment.name || "attachment",
                    attachment.type || "application/octet-stream",
                    attachment.size || 0,
                    attachment.dataUrl
                ]
            );
        }

        await connection.commit();

        res.status(201).json({
            message: "Message sent successfully",
            message_id: messageId
        });

    } catch (error) {
        await connection.rollback();

        console.error("POST message error:", error.message);

        res.status(500).json({
            message: "Failed to send message",
            error: error.message
        });

    } finally {
        connection.release();
    }
});


// MARK message as read
app.patch("/api/messages/:id/read", async (req, res) => {
    try {
        const [result] = await db.query(
            `
            UPDATE messages
            SET is_read = 1
            WHERE id = ?
            `,
            [req.params.id]
        );

        if (result.affectedRows === 0) {
            return res.status(404).json({
                message: "Message not found"
            });
        }

        res.json({
            message: "Message marked as read"
        });

    } catch (error) {
        console.error("PATCH message read error:", error.message);

        res.status(500).json({
            message: "Failed to update message"
        });
    }
});


// MARK all messages to a user as read
app.patch("/api/messages/read-all", async (req, res) => {
    try {
        const email = normalizeEmail(req.body.email);

        if (!email) {
            return res.status(400).json({
                message: "Email is required"
            });
        }

        const [result] = await db.query(
            `
            UPDATE messages
            SET is_read = 1
            WHERE LOWER(receiver) = ?
            `,
            [email]
        );

        res.json({
            message: "Messages marked as read",
            affected: result.affectedRows
        });

    } catch (error) {
        console.error("PATCH read-all error:", error.message);

        res.status(500).json({
            message: "Failed to mark messages as read"
        });
    }
});


// DELETE message
app.delete("/api/messages/:id", async (req, res) => {
    try {
        const [result] = await db.query(
            "DELETE FROM messages WHERE id = ?",
            [req.params.id]
        );

        if (result.affectedRows === 0) {
            return res.status(404).json({
                message: "Message not found"
            });
        }

        res.json({
            message: "Message deleted successfully"
        });

    } catch (error) {
        console.error("DELETE message error:", error.message);

        res.status(500).json({
            message: "Failed to delete message",
            error: error.message
        });
    }
});


// ============================================================
// RECYCLE BIN API
// ============================================================

// GET recycle bin
app.get("/api/recycle-bin", async (req, res) => {
    try {
        const [rows] = await db.query(`
            SELECT
                id,
                bin_id,
                item_type,
                original_id,
                key_name,
                meta_context,
                payload,
                days_remaining,
                deleted_at
            FROM recycle_bin
            ORDER BY deleted_at DESC, id DESC
        `);

        res.json(rows);

    } catch (error) {
        console.error("GET recycle bin error:", error.message);

        res.status(500).json({
            message: "Failed to fetch recycle bin",
            error: error.message
        });
    }
});


// MOVE Property / Unit / Tenant to recycle bin
app.post("/api/recycle-bin", async (req, res) => {
    const connection = await db.getConnection();

    try {
        const {
            type,
            originalId = req.body.original_id,
            keyName = req.body.key_name,
            metaContext = req.body.meta_context,
            payload
        } = req.body;

        if (!type || !originalId || !payload) {
            connection.release();

            return res.status(400).json({
                message: "type, originalId and payload are required"
            });
        }

        if (!["Property", "Unit", "Tenant"].includes(type)) {
            connection.release();

            return res.status(400).json({
                message: "Invalid recycle bin item type"
            });
        }

        await connection.beginTransaction();

        const binId =
            Date.now() + Math.floor(Math.random() * 100);

        await connection.query(
            `
            INSERT INTO recycle_bin
                (
                    bin_id,
                    item_type,
                    original_id,
                    key_name,
                    meta_context,
                    payload,
                    days_remaining,
                    deleted_at
                )
            VALUES
                (?, ?, ?, ?, ?, ?, 60, NOW())
            `,
            [
                binId,
                type,
                originalId,
                keyName || "",
                metaContext || "",
                JSON.stringify(payload)
            ]
        );

        if (type === "Property") {
            const [r] = await connection.query("UPDATE properties SET is_deleted=1 WHERE id=?", [originalId]);
            if (!r.affectedRows) throw new Error("Original property ID was not found");
        }

        if (type === "Unit") {
            const [r] = await connection.query("UPDATE units SET is_deleted=1 WHERE id=?", [originalId]);
            if (!r.affectedRows) throw new Error("Original unit ID was not found");
        }

        if (type === "Tenant") {
            const [r] = await connection.query("UPDATE tenants SET is_deleted=1 WHERE id=?", [originalId]);
            if (!r.affectedRows) throw new Error("Original tenant ID was not found");
        }

        await connection.commit();

        res.status(201).json({
            message: "Asset moved to recycle bin successfully",
            bin_id: binId
        });

    } catch (error) {
        await connection.rollback();

        console.error("Recycle bin move error:", error.message);

        res.status(500).json({
            message: "Failed to move asset to recycle bin",
            error: error.message
        });

    } finally {
        connection.release();
    }
});


// RESTORE recycle bin item
app.post("/api/recycle-bin/:binId/restore", async (req, res) => {
    const connection = await db.getConnection();

    try {
        const [items] = await connection.query(
            `
            SELECT *
            FROM recycle_bin
            WHERE bin_id = ?
            LIMIT 1
            `,
            [req.params.binId]
        );

        if (items.length === 0) {
            connection.release();

            return res.status(404).json({
                message: "Recycle bin item not found"
            });
        }

        const item = items[0];

        let payload = item.payload;

        if (typeof payload === "string") {
            payload = JSON.parse(payload);
        }

        await connection.beginTransaction();

        if (item.item_type === "Property") {
            const [r] = await connection.query("UPDATE properties SET is_deleted=0 WHERE id=?", [item.original_id]);
            if (!r.affectedRows) {
                // Legacy recycle records can still be restored by reinserting their original row.
                const landlordId = payload.landlord_id || null;
                await connection.query(`INSERT INTO properties (id,landlord_id,name,location,image,public_id,internal_uuid,payment_method,payment_account,management_fee_type,management_fee_value,is_deleted) VALUES (?,?,?,?,?,?,?,?,?,?,?,0)`, [item.original_id,landlordId,payload.name,payload.location,payload.image||null,payload.public_id||null,payload.internal_uuid||makeInternalUuid(),payload.payment_method||'Paybill',payload.payment_account||null,payload.management_fee_type||'fixed',money(payload.management_fee_value),]);
            }
        }


        if (item.item_type === "Unit") {
            const [r] = await connection.query("UPDATE units SET is_deleted=0 WHERE id=?", [item.original_id]);
            if (!r.affectedRows) {
                const propertyId = payload.property_id || null;
                await connection.query(`INSERT INTO units (id,property_id,unit_code,unit_type,monthly_rate,status,is_deleted) VALUES (?,?,?,?,?,?,0)`, [item.original_id,propertyId,payload.code||payload.unit_code,payload.type||payload.unit_type,Number(payload.rate||payload.monthly_rate||0),payload.status||'Vacant']);
            }
        }


        if (item.item_type === "Tenant") {
            const [r] = await connection.query("UPDATE tenants SET is_deleted=0 WHERE id=?", [item.original_id]);
            if (!r.affectedRows) {
                const unitId = payload.unit_id || null;
                await connection.query(`INSERT INTO tenants (id,unit_id,name,email,phone,deposit,balance,arrears,status,internal_uuid,public_id,is_deleted) VALUES (?,?,?,?,?,?,?,?,?,?,?,0)`, [item.original_id,unitId,payload.name,payload.email||null,payload.phone||null,Number(payload.depositHeld||payload.deposit||0),Number(payload.balance||0),Number(payload.arrears||0),payload.status||'Active',payload.internal_uuid||makeInternalUuid(),payload.public_id||null]);
            }
        }

        await connection.query(
            `
            DELETE FROM recycle_bin
            WHERE bin_id = ?
            `,
            [req.params.binId]
        );

        await connection.commit();

        res.json({
            message: "Asset restored successfully"
        });

    } catch (error) {
        await connection.rollback();

        console.error("Restore recycle bin error:", error.message);

        res.status(500).json({
            message: "Failed to restore asset",
            error: error.message
        });

    } finally {
        connection.release();
    }
});


// PERMANENTLY PURGE ONE ITEM
app.delete("/api/recycle-bin/:binId", async (req, res) => {
    try {
        const [result] = await db.query(
            `
            DELETE FROM recycle_bin
            WHERE bin_id = ?
            `,
            [req.params.binId]
        );

        if (result.affectedRows === 0) {
            return res.status(404).json({
                message: "Recycle bin item not found"
            });
        }

        res.json({
            message: "Recycle bin item permanently purged"
        });

    } catch (error) {
        console.error("Purge recycle bin error:", error.message);

        res.status(500).json({
            message: "Failed to purge recycle bin item",
            error: error.message
        });
    }
});


// PURGE ENTIRE RECYCLE BIN
app.delete("/api/recycle-bin", async (req, res) => {
    try {
        await db.query("DELETE FROM recycle_bin");

        res.json({
            message: "Recycle bin completely purged"
        });

    } catch (error) {
        console.error("Purge entire recycle bin error:", error.message);

        res.status(500).json({
            message: "Failed to purge recycle bin"
        });
    }
});


// ============================================================
// REPORTS API
// ============================================================
// Reports in your HTML are calculated from Properties, Units,
// Tenants and Payments rather than stored as a separate report
// record. Your HTML filters them by month, landlord and tenant.
// ============================================================


// TENANT REPORT
app.get("/api/reports/tenant", async (req, res) => {
    try {
        const month = req.query.month || new Date()
            .toISOString()
            .slice(0, 7);

        const email = normalizeEmail(req.query.email || "");
        const phone = normalizePhone(req.query.phone || "");
        const contact = normalizeEmail(req.query.contact || "");
        const lookup = contact || email || phone;

        let query = `
            SELECT
                t.id,
                t.public_id,
                t.internal_uuid,
                t.name,
                t.email,
                t.phone,
                u.unit_code,
                u.unit_type,
                u.monthly_rate,
                t.deposit,
                t.balance,
                t.arrears,
                COALESCE(
                    SUM(
                        CASE
                            WHEN DATE_FORMAT(p.payment_date, '%Y-%m') = ?
                            THEN p.amount
                            ELSE 0
                        END
                    ),
                    0
                ) AS paid
            FROM tenants t
            LEFT JOIN units u
                ON t.unit_id = u.id
            LEFT JOIN payments p
                ON p.tenant_id = t.id
        `;

        const params = [month];

        if (lookup) {
            query += `
                WHERE LOWER(COALESCE(t.email, '')) = ?
                   OR COALESCE(t.phone, '') = ?
            `;

            params.push(lookup.toLowerCase(), lookup);
        }

        query += `
            GROUP BY
                t.id,
                t.name,
                t.email,
                t.phone,
                u.unit_code,
                u.unit_type,
                u.monthly_rate,
                t.deposit,
                t.balance,
                t.arrears
            ORDER BY t.name
        `;

        const [rows] = await db.query(query, params);

        res.json(
            rows.map(t => ({
                name: t.name,
                email: t.email,
                phone: t.phone,
                tenantPhone: t.phone,
                unitCode: t.unit_code,
                unitType: t.unit_type,
                rent: Number(t.monthly_rate || 0),
                paid: Number(t.paid || 0),
                depositHeld: Number(t.deposit || 0),
                balance: Number(t.balance || 0),
                arrears: Number(t.arrears || 0),
                month
            }))
        );

    } catch (error) {
        console.error("Tenant report error:", error.message);

        res.status(500).json({
            message: "Failed to generate tenant report",
            error: error.message
        });
    }
});


// LANDLORD REPORT
app.get("/api/reports/landlord", async (req, res) => {
    try {
        const month = req.query.month || new Date()
            .toISOString()
            .slice(0, 7);

        const email = normalizeEmail(req.query.email || "");
        const phone = normalizePhone(req.query.phone || "");
        const contact = normalizeEmail(req.query.contact || "");
        const lookup = contact || email || phone;

        let query = `
            SELECT
                p.id,
                p.name,
                p.location,
                l.name AS landlord_name,
                l.name AS landlordName,
                l.email AS landlord,
                l.email AS landlordEmail,
                l.phone AS landlord_phone,
                l.phone AS landlordPhone,

                COUNT(DISTINCT u.id) AS units,

                SUM(
                    CASE
                        WHEN u.status = 'Occupied'
                        THEN 1
                        ELSE 0
                    END
                ) AS occupied,

                SUM(
                    CASE
                        WHEN u.status = 'Vacant'
                        THEN 1
                        ELSE 0
                    END
                ) AS vacant,

                COALESCE(
                    SUM(
                        CASE
                            WHEN DATE_FORMAT(pm.payment_date, '%Y-%m') = ?
                            THEN pm.amount
                            ELSE 0
                        END
                    ),
                    0
                ) AS collected,

                COALESCE(
                    SUM(DISTINCT t.arrears),
                    0
                ) AS arrears

            FROM properties p

            LEFT JOIN landlords l
                ON p.landlord_id = l.id

            LEFT JOIN units u
                ON u.property_id = p.id

            LEFT JOIN tenants t
                ON t.unit_id = u.id

            LEFT JOIN payments pm
                ON pm.tenant_id = t.id
        `;

        const params = [month];

        if (lookup) {
            query += `
                WHERE LOWER(COALESCE(l.email, '')) = ?
                   OR COALESCE(l.phone, '') = ?
            `;

            params.push(lookup.toLowerCase(), lookup);
        }

        query += `
            GROUP BY
                p.id,
                p.name,
                p.location,
                l.name,
                l.email,
                l.phone

            ORDER BY p.name
        `;

        const [rows] = await db.query(query, params);

        res.json(
            rows.map(p => {
                const units = Number(p.units || 0);
                const occupied = Number(p.occupied || 0);

                return {
                    property: p.name,
                    location: p.location,
                    landlordName: p.landlord_name,
                    landlord: p.landlord,
                    landlordPhone: p.landlord_phone,
                    units,
                    occupied,
                    vacant: Number(p.vacant || 0),
                    occupancy: units
                        ? Math.round((occupied / units) * 100)
                        : 0,
                    collected: Number(p.collected || 0),
                    arrears: Number(p.arrears || 0),
                    month
                };
            })
        );

    } catch (error) {
        console.error("Landlord report error:", error.message);

        res.status(500).json({
            message: "Failed to generate landlord report",
            error: error.message
        });
    }
});


// ============================================================
// DASHBOARD SUMMARY API
// ============================================================

app.get("/api/dashboard/summary", async (req, res) => {
    try {

        const [[propertyCount]] = await db.query(
            "SELECT COUNT(*) AS total FROM properties"
        );

        const [[unitStats]] = await db.query(`
            SELECT
                COUNT(*) AS total,
                SUM(status = 'Occupied') AS occupied
            FROM units
        `);

        const [[tenantCount]] = await db.query(
            "SELECT COUNT(*) AS total FROM tenants"
        );

        const [[paymentStats]] = await db.query(`
            SELECT
                COALESCE(SUM(amount), 0) AS collected
            FROM payments
        `);

        const [[arrearsStats]] = await db.query(`
            SELECT
                COALESCE(SUM(arrears), 0) AS arrears
            FROM tenants
        `);

        const totalUnits = Number(unitStats.total || 0);
        const occupiedUnits = Number(unitStats.occupied || 0);

        res.json({
            properties: Number(propertyCount.total || 0),
            units: totalUnits,
            occupiedUnits,
            tenants: Number(tenantCount.total || 0),
            collected: Number(paymentStats.collected || 0),
            outstanding: Number(arrearsStats.arrears || 0),
            occupancy: totalUnits
                ? Math.round((occupiedUnits / totalUnits) * 100)
                : 0
        });

    } catch (error) {
        console.error("Dashboard summary error:", error.message);

        res.status(500).json({
            message: "Failed to load dashboard summary",
            error: error.message
        });
    }
});


// ============================================================
// PORTAL DATA APIs
// ============================================================


// LANDLORD PORTFOLIO — identify by email OR phone
app.get("/api/portal/landlord/:contact", async (req, res) => {
    try {
        const contact = decodeURIComponent(req.params.contact || "").trim();

        const [properties] = await db.query(
            `
            SELECT
                p.id,
                p.public_id,
                p.name,
                p.location,
                p.image,
                p.payment_method,
                p.payment_account,
                p.management_fee_type,
                p.management_fee_value,
                l.public_id AS landlord_public_id,
                l.name AS landlord_name,
                l.name AS landlordName,
                l.email AS landlord,
                l.email AS landlordEmail,
                l.phone AS landlord_phone,
                l.phone AS landlordPhone
            FROM properties p
            INNER JOIN landlords l
                ON p.landlord_id = l.id
            WHERE LOWER(COALESCE(l.email, '')) = ?
               OR COALESCE(l.phone, '') = ?
            ORDER BY p.name
            `,
            [contact.toLowerCase(), contact]
        );

        const [units] = await db.query(
            `
            SELECT
                u.id,
                u.unit_code,
                u.unit_type,
                u.monthly_rate,
                u.status,
                p.name AS property_name
            FROM units u
            INNER JOIN properties p
                ON u.property_id = p.id
            INNER JOIN landlords l
                ON p.landlord_id = l.id
            WHERE LOWER(COALESCE(l.email, '')) = ?
               OR COALESCE(l.phone, '') = ?
            ORDER BY p.name, u.unit_code
            `,
            [contact.toLowerCase(), contact]
        );

        const propertyIds = properties.map(p => p.id);
        let utilities = [], expenses = [];
        if (propertyIds.length) {
            const marks = propertyIds.map(() => '?').join(',');
            const [urows] = await db.query(`SELECT u.*,p.public_id property_public_id,p.name property_name FROM utilities u JOIN properties p ON u.property_id=p.id WHERE u.property_id IN (${marks})`, propertyIds);
            const [erows] = await db.query(`SELECT e.*,p.public_id property_public_id,p.name property_name FROM expenses e JOIN properties p ON e.property_id=p.id WHERE e.property_id IN (${marks}) ORDER BY e.expense_date DESC`, propertyIds);
            utilities = urows; expenses = erows;
        }
        res.json({ properties, units, utilities, expenses });

    } catch (error) {
        console.error("Landlord portal error:", error.message);

        res.status(500).json({
            message: "Failed to load landlord portal",
            error: error.message
        });
    }
});


// TENANT PORTFOLIO — identify by email OR phone
app.get("/api/portal/tenant/:contact", async (req, res) => {
    try {
        const contact = decodeURIComponent(req.params.contact || "").trim();

        const [rows] = await db.query(
            `
            SELECT
                t.id,
                t.name,
                t.email,
                t.phone,
                t.phone AS tenant_phone,
                t.deposit,
                t.wallet_balance,
                t.balance,
                t.arrears,
                t.status,
                u.unit_code,
                u.unit_type,
                u.monthly_rate,
                p.public_id AS property_public_id,
                p.name AS property_name,
                p.location,
                p.payment_method,
                p.payment_account
            FROM tenants t
            LEFT JOIN units u
                ON t.unit_id = u.id
            LEFT JOIN properties p
                ON u.property_id = p.id
            WHERE LOWER(COALESCE(t.email, '')) = ?
               OR COALESCE(t.phone, '') = ?
            LIMIT 1
            `,
            [contact.toLowerCase(), contact]
        );

        if (rows.length === 0) {
            return res.status(404).json({
                message: "Tenant not found"
            });
        }

        res.json(rows[0]);

    } catch (error) {
        console.error("Tenant portal error:", error.message);

        res.status(500).json({
            message: "Failed to load tenant portal",
            error: error.message
        });
    }
});


// ============================================================
// KLEA PROPERTIES ADVANCED CRM API
// Invoices, Expenses, Groups, Team, Permissions, Notifications,
// Calendar, Billing, and consolidated reporting.
// ============================================================

app.get('/api/invoices', async (req,res)=>{
    try{
        const [rows]=await db.query(`SELECT i.*,i.public_id,p.public_id property_public_id,p.name property_name,u.unit_code,t.public_id tenant_public_id,t.name tenant_name FROM invoices i LEFT JOIN properties p ON i.property_id=p.id LEFT JOIN units u ON i.unit_id=u.id LEFT JOIN tenants t ON i.tenant_id=t.id ORDER BY i.invoice_date DESC,i.id DESC`);
        res.json(rows);
    }catch(e){res.status(500).json({message:'Failed to fetch invoices',error:e.message});}
});

app.post('/api/invoices', async(req,res)=>{
    const c=await db.getConnection();
    try{
        const tenantId=req.body.tenant_id||null, propertyId=req.body.property_id||null, invoiceType=String(req.body.invoice_type||'rent').toLowerCase();
        const amount=money(req.body.amount||req.body.invoice_amount), note=String(req.body.note||'').slice(0,1000), invoiceDate=req.body.invoice_date||new Date().toISOString().slice(0,10), dueDate=req.body.due_date||null;
        if(!amount || amount<0) return res.status(400).json({message:'Invoice amount is required'});
        if(note.length>1000)return res.status(400).json({message:'Invoice note cannot exceed 1000 characters'});
        await c.beginTransaction();
        if(tenantId){
            const [t]=await c.query('SELECT id,unit_id FROM tenants WHERE id=?',[tenantId]);
            if(!t.length){await c.rollback();return res.status(404).json({message:'Tenant not found'});}
            const [loc]=await c.query(`SELECT p.location FROM units u JOIN properties p ON u.property_id=p.id WHERE u.id=?`,[t[0].unit_id]);
            const publicId=await createUniqueKleaPublicId('property',loc[0]?.location||'KEN',c);
            // public invoice IDs intentionally use the same public-safe random pattern but are not identity IDs.
            const invoicePublicId='INV-'+String(Date.now()).slice(-8)+'-'+crypto.randomBytes(3).toString('hex').toUpperCase();
            const [r]=await c.query(`INSERT INTO invoices(internal_uuid,public_id,property_id,unit_id,tenant_id,invoice_type,item_description,amount,note,invoice_date,due_date,combine_with_other,status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,[makeInternalUuid(),invoicePublicId,propertyId||null,t[0].unit_id||null,tenantId,invoiceType,String(req.body.item_description||req.body.item||invoiceType),amount,note,invoiceDate,dueDate,Boolean(req.body.combine_with_other||req.body.combine),'sent']);
            await allocateTenantUnappliedPayments(c,Number(tenantId),r.insertId,amount);
            const [unitProperty]=await c.query('SELECT property_id FROM units WHERE id=?',[t[0].unit_id]);
            const incomeCode=invoiceType.includes('util')?'4200':(invoiceType.includes('service')?'4100':(invoiceType.includes('rent')?'4000':'4300'));
            await postSourceJournal(c,{entryDate:invoiceDate,description:`Invoice ${invoicePublicId} — ${invoiceType}`,sourceType:'invoice',sourceId:r.insertId,debitCode:'1100',creditCode:incomeCode,amount,propertyId:propertyId||unitProperty[0]?.property_id||null,tenantId:Number(tenantId)});
            await c.commit(); return res.status(201).json({message:'Invoice created successfully',invoice_id:r.insertId,public_id:invoicePublicId});
        }
        if(propertyId){
            const [p]=await c.query('SELECT id FROM properties WHERE id=?',[propertyId]); if(!p.length){await c.rollback();return res.status(404).json({message:'Property not found'});}
            const [tenants]=await c.query(`SELECT t.id,t.unit_id FROM tenants t JOIN units u ON t.unit_id=u.id WHERE u.property_id=?`,[propertyId]);
            const created=[];
            for(const t of tenants){const invoicePublicId='INV-'+String(Date.now()).slice(-8)+'-'+crypto.randomBytes(3).toString('hex').toUpperCase();const[r]=await c.query(`INSERT INTO invoices(internal_uuid,public_id,property_id,unit_id,tenant_id,invoice_type,item_description,amount,note,invoice_date,due_date,combine_with_other,status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,[makeInternalUuid(),invoicePublicId,propertyId,t.unit_id,t.id,invoiceType,String(req.body.item_description||req.body.item||invoiceType),amount,note,invoiceDate,dueDate,Boolean(req.body.combine_with_other||req.body.combine),'sent']);await allocateTenantUnappliedPayments(c,Number(t.id),r.insertId,amount);const incomeCode=invoiceType.includes('util')?'4200':(invoiceType.includes('service')?'4100':(invoiceType.includes('rent')?'4000':'4300'));await postSourceJournal(c,{entryDate:invoiceDate,description:`Invoice ${invoicePublicId} — ${invoiceType}`,sourceType:'invoice',sourceId:r.insertId,debitCode:'1100',creditCode:incomeCode,amount,propertyId:Number(propertyId),tenantId:Number(t.id)});created.push(r.insertId);}
            await c.commit(); return res.status(201).json({message:`Invoice sent to ${created.length} tenant(s)`,invoice_ids:created});
        }
        await c.rollback(); return res.status(400).json({message:'Select a tenant or property'});
    }catch(e){try{await c.rollback();}catch(_){}res.status(500).json({message:'Failed to create invoice',error:e.message});}finally{c.release();}
});

app.put('/api/invoices/:id',async(req,res)=>{const c=await db.getConnection();try{const amount=money(req.body.amount);if(!(amount>0))return res.status(400).json({message:'Invoice amount must be greater than zero'});await c.beginTransaction();const[old]=await c.query('SELECT * FROM invoices WHERE id=? FOR UPDATE',[req.params.id]);if(!old.length){await c.rollback();return res.status(404).json({message:'Invoice not found'});}const[alloc]=await c.query('SELECT COALESCE(SUM(amount),0) allocated FROM payment_allocations WHERE invoice_id=?',[req.params.id]);if(amount+0.001<Number(alloc[0].allocated)){await c.rollback();return res.status(409).json({message:'The new invoice amount cannot be lower than payments already allocated to it.'});}if(['cancelled','void'].includes(String(req.body.status||'').toLowerCase())&&Number(alloc[0].allocated)>0){await c.rollback();return res.status(409).json({message:'This invoice has allocated payments. Reverse or reallocate those payments before cancelling it.'});}await reverseSourceJournal(c,'invoice',Number(req.params.id),'Invoice amended');await c.query(`UPDATE invoices SET amount=?,note=?,invoice_date=?,due_date=?,status=?,item_description=? WHERE id=?`,[amount,String(req.body.note||'').slice(0,1000),req.body.invoice_date||null,req.body.due_date||null,req.body.status||'sent',req.body.item_description||null,req.params.id]);const invoiceType=String(old[0].invoice_type||'rent').toLowerCase(),incomeCode=invoiceType.includes('util')?'4200':(invoiceType.includes('service')?'4100':(invoiceType.includes('rent')?'4000':'4300'));if(!['cancelled','void','draft'].includes(String(req.body.status||'sent').toLowerCase()))await postSourceJournal(c,{entryDate:req.body.invoice_date||old[0].invoice_date,description:`Invoice ${old[0].public_id||req.params.id} — amended`,sourceType:'invoice',sourceId:Number(req.params.id),debitCode:'1100',creditCode:incomeCode,amount,propertyId:old[0].property_id,tenantId:old[0].tenant_id});await c.commit();res.json({message:'Invoice and accounting entry updated successfully'});}catch(e){try{await c.rollback();}catch(_){}res.status(500).json({message:'Failed to update invoice',error:process.env.NODE_ENV==='development'?e.message:undefined});}finally{c.release();}});
app.delete('/api/invoices/:id',async(req,res)=>{const c=await db.getConnection();try{await c.beginTransaction();const[old]=await c.query('SELECT id FROM invoices WHERE id=? FOR UPDATE',[req.params.id]);if(!old.length){await c.rollback();return res.status(404).json({message:'Invoice not found'});}const[alloc]=await c.query('SELECT COALESCE(SUM(amount),0) allocated FROM payment_allocations WHERE invoice_id=?',[req.params.id]);if(Number(alloc[0].allocated)>0){await c.rollback();return res.status(409).json({message:'This invoice has payment allocations. It cannot be deleted until those payments are reallocated or reversed. You can mark it cancelled after resolving allocations.'});}await reverseSourceJournal(c,'invoice',Number(req.params.id),'Invoice deleted');await c.query('DELETE FROM invoices WHERE id=?',[req.params.id]);await c.commit();res.json({message:'Invoice deleted and accounting entry reversed'});}catch(e){try{await c.rollback();}catch(_){}res.status(500).json({message:'Failed to delete invoice',error:process.env.NODE_ENV==='development'?e.message:undefined});}finally{c.release();}});

app.get('/api/expenses',async(req,res)=>{try{const[rows]=await db.query(`SELECT e.*,e.public_id,p.public_id property_public_id,p.name property_name,u.unit_code,t.public_id tenant_public_id,t.name tenant_name FROM expenses e LEFT JOIN properties p ON e.property_id=p.id LEFT JOIN units u ON e.unit_id=u.id LEFT JOIN tenants t ON e.tenant_id=t.id ORDER BY e.expense_date DESC,e.id DESC`);res.json(rows);}catch(e){res.status(500).json({message:'Failed to fetch expenses',error:e.message});}});
app.post('/api/expenses',async(req,res)=>{const c=await db.getConnection();try{const propertyId=req.body.property_id||null,unitId=req.body.unit_id||null,tenantId=req.body.tenant_id||null,amount=money(req.body.amount);if(!propertyId||amount<=0)return res.status(400).json({message:'Property and a positive expense amount are required'});await c.beginTransaction();const publicId='EXP-'+String(Date.now()).slice(-8)+'-'+crypto.randomBytes(3).toString('hex').toUpperCase();const category=String(req.body.category||'Other'),method=String(req.body.payment_method||'Cash'),date=req.body.expense_date||new Date().toISOString().slice(0,10),status=String(req.body.status||'paid');const[r]=await c.query(`INSERT INTO expenses(internal_uuid,public_id,property_id,unit_id,tenant_id,category,description,amount,payment_method,expense_date,status,receipt_file) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,[makeInternalUuid(),publicId,propertyId,unitId,tenantId,category,String(req.body.description||'').slice(0,1000),amount,method,date,status,req.body.receipt_file||null]);const mk=method.toLowerCase(),creditCode=status.toLowerCase()==='paid'?(mk.includes('bank')?'1020':(mk.includes('mpesa')?'1010':'1000')):'2000';const debitCode=category.toLowerCase().includes('maint')||category.toLowerCase().includes('repair')?'5100':(category.toLowerCase().includes('util')?'5200':'5000');await postSourceJournal(c,{entryDate:date,description:`Expense ${publicId} — ${category}`,sourceType:'expense',sourceId:r.insertId,debitCode,creditCode,amount,propertyId:Number(propertyId),tenantId:tenantId?Number(tenantId):null});await c.commit();res.status(201).json({message:'Expense saved and posted to accounting successfully',expense_id:r.insertId,public_id:publicId});}catch(e){try{await c.rollback();}catch(_){}res.status(500).json({message:'Failed to save expense',error:process.env.NODE_ENV==='development'?e.message:undefined});}finally{c.release();}});
app.put('/api/expenses/:id',async(req,res)=>{const c=await db.getConnection();try{const amount=money(req.body.amount);if(!(amount>0))return res.status(400).json({message:'Expense amount must be greater than zero'});await c.beginTransaction();const[old]=await c.query('SELECT * FROM expenses WHERE id=? FOR UPDATE',[req.params.id]);if(!old.length){await c.rollback();return res.status(404).json({message:'Expense not found'});}await reverseSourceJournal(c,'expense',Number(req.params.id),'Expense amended');const propertyId=req.body.property_id||old[0].property_id,tenantId=req.body.tenant_id||null,category=req.body.category||'Other',method=req.body.payment_method||'Cash',date=req.body.expense_date||old[0].expense_date,status=req.body.status||'paid';await c.query(`UPDATE expenses SET property_id=?,unit_id=?,tenant_id=?,category=?,description=?,amount=?,payment_method=?,expense_date=?,status=?,receipt_file=? WHERE id=?`,[propertyId,req.body.unit_id||null,tenantId,category,String(req.body.description||'').slice(0,1000),amount,method,date,status,req.body.receipt_file||null,req.params.id]);const mk=String(method).toLowerCase(),creditCode=String(status).toLowerCase()==='paid'?(mk.includes('bank')?'1020':(mk.includes('mpesa')?'1010':'1000')):'2000',debitCode=String(category).toLowerCase().includes('maint')||String(category).toLowerCase().includes('repair')?'5100':(String(category).toLowerCase().includes('util')?'5200':'5000');await postSourceJournal(c,{entryDate:date,description:`Expense ${old[0].public_id||req.params.id} — amended`,sourceType:'expense',sourceId:Number(req.params.id),debitCode,creditCode,amount,propertyId:Number(propertyId),tenantId:tenantId?Number(tenantId):null});await c.commit();res.json({message:'Expense and accounting entry updated successfully'});}catch(e){try{await c.rollback();}catch(_){}res.status(500).json({message:'Failed to update expense',error:process.env.NODE_ENV==='development'?e.message:undefined});}finally{c.release();}});
app.delete('/api/expenses/:id',async(req,res)=>{const c=await db.getConnection();try{await c.beginTransaction();const[old]=await c.query('SELECT id FROM expenses WHERE id=? FOR UPDATE',[req.params.id]);if(!old.length){await c.rollback();return res.status(404).json({message:'Expense not found'});}await reverseSourceJournal(c,'expense',Number(req.params.id),'Expense deleted');await c.query('DELETE FROM expenses WHERE id=?',[req.params.id]);await c.commit();res.json({message:'Expense deleted and accounting entry reversed'});}catch(e){try{await c.rollback();}catch(_){}res.status(500).json({message:'Failed to delete expense',error:process.env.NODE_ENV==='development'?e.message:undefined});}finally{c.release();}});

app.get('/api/property-groups',async(req,res)=>{try{const[groups]=await db.query(`SELECT g.*,COUNT(gp.property_id) property_count FROM property_groups g LEFT JOIN property_group_properties gp ON g.id=gp.group_id GROUP BY g.id ORDER BY g.id DESC`);for(const g of groups){const[p]=await db.query(`SELECT p.id,p.public_id,p.name,p.location,p.payment_method,p.payment_account,COALESCE((SELECT SUM(u.monthly_rate) FROM units u WHERE u.property_id=p.id AND LOWER(u.status)='occupied' AND u.is_deleted=0),0) expected_rent,COALESCE((SELECT SUM(pay.amount) FROM payments pay JOIN tenants tt ON pay.tenant_id=tt.id JOIN units uu ON tt.unit_id=uu.id WHERE uu.property_id=p.id AND pay.payment_date>=DATE_FORMAT(CURDATE(),'%Y-%m-01') AND pay.payment_date<DATE_ADD(DATE_FORMAT(CURDATE(),'%Y-%m-01'),INTERVAL 1 MONTH)),0) amount_collected FROM property_group_properties gp JOIN properties p ON gp.property_id=p.id WHERE gp.group_id=? AND p.is_deleted=0 ORDER BY p.location,p.name`,[g.id]);g.properties=p;}res.json(groups);}catch(e){res.status(500).json({message:'Failed to fetch property groups',error:e.message});}});
app.post('/api/property-groups',async(req,res)=>{const c=await db.getConnection();try{const name=String(req.body.group_name||req.body.name||'').trim(),team=String(req.body.team_code||'Team A').trim(),location=String(req.body.location||'').trim();const propertyIds=Array.isArray(req.body.property_ids)?req.body.property_ids:[];if(!name)return res.status(400).json({message:'Group name is required'});if(propertyIds.length>4)return res.status(400).json({message:'A group can manage a maximum of 4 properties'});await c.beginTransaction();const [teamRows]=await c.query('SELECT DISTINCT property_id FROM property_group_properties gp JOIN property_groups g ON gp.group_id=g.id WHERE g.team_code=?',[team]);const teamAssigned=new Set(teamRows.map(r=>String(r.property_id)));for(const pid of propertyIds)teamAssigned.add(String(pid));if(teamAssigned.size>4){await c.rollback();return res.status(400).json({message:'Each team can manage a maximum of 4 properties across its groups'});}const publicId='GRP-'+String(Date.now()).slice(-8)+'-'+crypto.randomBytes(3).toString('hex').toUpperCase();const[r]=await c.query(`INSERT INTO property_groups(internal_uuid,public_id,group_name,team_code,location) VALUES(?,?,?,?,?)`,[makeInternalUuid(),publicId,name,team,location]);for(const pid of propertyIds){await c.query(`INSERT INTO property_group_properties(group_id,property_id) VALUES(?,?)`,[r.insertId,pid]);}await c.commit();res.status(201).json({message:'Property group created successfully',group_id:r.insertId,public_id:publicId});}catch(e){try{await c.rollback();}catch(_){}res.status(500).json({message:'Failed to create property group',error:e.message});}finally{c.release();}});
app.put('/api/property-groups/:id',async(req,res)=>{const c=await db.getConnection();try{const ids=Array.isArray(req.body.property_ids)?req.body.property_ids:[];if(ids.length>4)return res.status(400).json({message:'A group can manage a maximum of 4 properties'});await c.beginTransaction();await c.query(`UPDATE property_groups SET group_name=?,team_code=?,location=? WHERE id=?`,[req.body.group_name||req.body.name,req.body.team_code||'Team A',req.body.location||'',req.params.id]);await c.query('DELETE FROM property_group_properties WHERE group_id=?',[req.params.id]);for(const pid of ids)await c.query('INSERT INTO property_group_properties(group_id,property_id) VALUES(?,?)',[req.params.id,pid]);await c.commit();res.json({message:'Property group updated successfully'});}catch(e){try{await c.rollback();}catch(_){}res.status(500).json({message:'Failed to update property group',error:e.message});}finally{c.release();}});
app.delete('/api/property-groups/:id',async(req,res)=>{try{const[r]=await db.query('DELETE FROM property_groups WHERE id=?',[req.params.id]);if(!r.affectedRows)return res.status(404).json({message:'Property group not found'});res.json({message:'Property group deleted successfully'});}catch(e){res.status(500).json({message:'Failed to delete property group',error:e.message});}});
app.get('/api/property-groups/:id/dashboard',async(req,res)=>{try{const[g]=await db.query('SELECT * FROM property_groups WHERE id=?',[req.params.id]);if(!g.length)return res.status(404).json({message:'Property group not found'});const[p]=await db.query(`SELECT p.*,COALESCE((SELECT SUM(u.monthly_rate) FROM units u WHERE u.property_id=p.id AND LOWER(u.status)='occupied'),0) expected_rent FROM property_group_properties gp JOIN properties p ON gp.property_id=p.id WHERE gp.group_id=?`,[req.params.id]);res.json({group:g[0],properties:p});}catch(e){res.status(500).json({message:'Failed to fetch group dashboard',error:e.message});}});

app.get('/api/team-members',async(req,res)=>{try{const[rows]=await db.query(`SELECT tm.*,COALESCE((SELECT GROUP_CONCAT(tmp.property_id) FROM team_member_properties tmp WHERE tmp.team_member_id=tm.id),'') assigned_property_ids FROM team_members tm ORDER BY tm.id DESC`);rows.forEach(r=>r.assigned_properties=r.assigned_property_ids?r.assigned_property_ids.split(',').map(Number):[]);res.json(rows);}catch(e){res.status(500).json({message:'Failed to fetch team members',error:e.message});}});
app.post('/api/team-members',async(req,res)=>{try{const publicId='TEAM-'+crypto.randomBytes(4).toString('hex').toUpperCase();const[r]=await db.query(`INSERT INTO team_members(internal_uuid,public_id,name,email,phone,role,status) VALUES(?,?,?,?,?,?,?)`,[makeInternalUuid(),publicId,String(req.body.name||'').trim(),normalizeEmail(req.body.email),normalizePhone(req.body.phone),req.body.role==='admin'?'admin':'editor','active']);res.status(201).json({message:'Team member created',team_member_id:r.insertId,public_id:publicId});}catch(e){res.status(500).json({message:'Failed to create team member',error:e.message});}});
app.put('/api/team-members/:id',async(req,res)=>{try{await db.query(`UPDATE team_members SET name=?,email=?,phone=?,role=? WHERE id=?`,[String(req.body.name||'').trim(),normalizeEmail(req.body.email),normalizePhone(req.body.phone),req.body.role==='admin'?'admin':'editor',req.params.id]);if(Array.isArray(req.body.property_ids)){await db.query('DELETE FROM team_member_properties WHERE team_member_id=?',[req.params.id]);for(const pid of req.body.property_ids.slice(0,4))await db.query('INSERT IGNORE INTO team_member_properties(team_member_id,property_id) VALUES(?,?)',[req.params.id,pid]);}res.json({message:'Team member updated'});}catch(e){res.status(500).json({message:'Failed to update team member',error:e.message});}});
app.get('/api/team-members/:id/permissions',async(req,res)=>{try{const[rows]=await db.query('SELECT * FROM team_permissions WHERE team_member_id=? ORDER BY page_key',[req.params.id]);res.json(rows);}catch(e){res.status(500).json({message:'Failed to fetch permissions',error:e.message});}});
app.post('/api/team-members/:id/permissions',async(req,res)=>{try{const p=req.body;await db.query(`INSERT INTO team_permissions(team_member_id,page_key,can_view,can_create,can_edit,can_delete) VALUES(?,?,?,?,?,?) ON DUPLICATE KEY UPDATE can_view=VALUES(can_view),can_create=VALUES(can_create),can_edit=VALUES(can_edit),can_delete=VALUES(can_delete)`,[req.params.id,p.page_key,!!p.can_view,!!p.can_create,!!p.can_edit,!!p.can_delete]);res.json({message:'Permission saved'});}catch(e){res.status(500).json({message:'Failed to save permission',error:e.message});}});

app.get('/api/notifications',async(req,res)=>{try{const[rows]=await db.query(`SELECT n.*,p.public_id property_public_id,t.public_id tenant_public_id FROM notifications n LEFT JOIN properties p ON n.property_id=p.id LEFT JOIN tenants t ON n.tenant_id=t.id ORDER BY n.created_at DESC`);res.json(rows);}catch(e){res.status(500).json({message:'Failed to fetch notifications',error:e.message});}});
app.put('/api/notifications/:id/read',async(req,res)=>{try{await db.query('UPDATE notifications SET is_read=1 WHERE id=?',[req.params.id]);res.json({message:'Notification marked as read'});}catch(e){res.status(500).json({message:'Failed to update notification',error:e.message});}});
app.post('/api/notifications',async(req,res)=>{try{const publicId='NTF-'+crypto.randomBytes(4).toString('hex').toUpperCase();const[r]=await db.query(`INSERT INTO notifications(internal_uuid,public_id,recipient_team_member_id,property_id,tenant_id,notification_type,title,message,is_read,due_at) VALUES(?,?,?,?,?,?,?,?,?,?)`,[makeInternalUuid(),publicId,req.body.recipient_team_member_id||null,req.body.property_id||null,req.body.tenant_id||null,req.body.notification_type||'general',req.body.title||'Notification',req.body.message||'',false,req.body.due_at||null]);res.status(201).json({message:'Notification created',id:r.insertId,public_id:publicId});}catch(e){res.status(500).json({message:'Failed to create notification',error:e.message});}});

app.get('/api/calendar/events',async(req,res)=>{try{const[rows]=await db.query(`SELECT c.*,p.public_id property_public_id,t.public_id tenant_public_id FROM calendar_events c LEFT JOIN properties p ON c.property_id=p.id LEFT JOIN tenants t ON c.tenant_id=t.id ORDER BY c.start_at`);res.json(rows);}catch(e){res.status(500).json({message:'Failed to fetch calendar events',error:e.message});}});
app.post('/api/calendar/events',async(req,res)=>{try{const publicId='CAL-'+crypto.randomBytes(4).toString('hex').toUpperCase();const[r]=await db.query(`INSERT INTO calendar_events(internal_uuid,public_id,property_id,tenant_id,event_type,title,description,start_at,end_at,status) VALUES(?,?,?,?,?,?,?,?,?,?)`,[makeInternalUuid(),publicId,req.body.property_id||null,req.body.tenant_id||null,req.body.event_type||'general',req.body.title||'Calendar event',req.body.description||'',req.body.start_at,req.body.end_at||null,req.body.status||'scheduled']);res.status(201).json({message:'Calendar event created',id:r.insertId,public_id:publicId});}catch(e){res.status(500).json({message:'Failed to create calendar event',error:e.message});}});
app.put('/api/calendar/events/:id',async(req,res)=>{try{const[r]=await db.query(`UPDATE calendar_events SET title=?,description=?,start_at=?,end_at=?,status=? WHERE id=?`,[req.body.title,req.body.description||'',req.body.start_at,req.body.end_at||null,req.body.status||'scheduled',req.params.id]);if(!r.affectedRows)return res.status(404).json({message:'Calendar event not found'});res.json({message:'Calendar event updated'});}catch(e){res.status(500).json({message:'Failed to update calendar event',error:e.message});}});

app.get('/api/billing/plans',async(req,res)=>res.json([{code:'M4',name:'Monthly up to 4 properties',amount:3000,cycle:'monthly',property_limit:4},{code:'Y4',name:'Annual up to 4 properties',amount:30000,cycle:'yearly',property_limit:4},{code:'M10',name:'Monthly up to 10 properties',amount:7000,cycle:'monthly',property_limit:10},{code:'Y10',name:'Annual up to 10 properties',amount:45000,cycle:'yearly',property_limit:10},{code:'MU',name:'Monthly unlimited',amount:10000,cycle:'monthly',property_limit:null},{code:'YU',name:'Annual unlimited',amount:110000,cycle:'yearly',property_limit:null}]));

app.get('/api/reports/overview',async(req,res)=>{try{const[[p]] = await db.query('SELECT COUNT(*) count FROM properties');const[[t]]=await db.query('SELECT COUNT(*) count FROM tenants');const[[u]]=await db.query('SELECT COUNT(*) count FROM units');const[[inv]]=await db.query('SELECT COUNT(*) count,COALESCE(SUM(amount),0) total FROM invoices');const[[exp]]=await db.query('SELECT COUNT(*) count,COALESCE(SUM(amount),0) total FROM expenses');const[[util]]=await db.query('SELECT COUNT(*) count,COALESCE(SUM(monthly_total),0) monthly_total FROM utilities');const[[pay]]=await db.query('SELECT COUNT(*) count,COALESCE(SUM(amount),0) total FROM payments');res.json({properties:Number(p.count),tenants:Number(t.count),units:Number(u.count),invoices:{count:Number(inv.count),total:money(inv.total)},expenses:{count:Number(exp.count),total:money(exp.total)},utilities:{count:Number(util.count),monthly_total:money(util.monthly_total)},payments:{count:Number(pay.count),total:money(pay.total)}});}catch(e){res.status(500).json({message:'Failed to generate overview report',error:e.message});}});


// ============================================================
// ACCOUNTING READ APIs — trial balance, journal, ledgers, controls
// ============================================================
app.get('/api/accounting/accounts',async(req,res)=>{try{const[rows]=await db.query(`SELECT id,account_code,account_name,account_type,normal_balance,is_control_account,is_active FROM chart_of_accounts ORDER BY account_code`);res.json(rows);}catch(e){res.status(500).json({message:'Could not load chart of accounts. Apply the Phase 1 accounting migration first.',error:process.env.NODE_ENV==='development'?e.message:undefined});}});
app.get('/api/accounting/overview',async(req,res)=>{try{const[[totals]]=await db.query(`SELECT COALESCE(SUM(jl.debit),0) total_debits,COALESCE(SUM(jl.credit),0) total_credits,COUNT(DISTINCT je.id) journal_count FROM journal_entries je JOIN journal_lines jl ON jl.journal_entry_id=je.id WHERE je.status='posted'`);const[[ar]]=await db.query(`SELECT COALESCE(SUM(debit-credit),0) balance FROM journal_lines jl JOIN chart_of_accounts a ON a.id=jl.account_id JOIN journal_entries je ON je.id=jl.journal_entry_id WHERE a.account_code='1100' AND je.status='posted'`);const[[cash]]=await db.query(`SELECT COALESCE(SUM(debit-credit),0) balance FROM journal_lines jl JOIN chart_of_accounts a ON a.id=jl.account_id JOIN journal_entries je ON je.id=jl.journal_entry_id WHERE a.account_code IN ('1000','1010','1020') AND je.status='posted'`);res.json({total_debits:money(totals.total_debits),total_credits:money(totals.total_credits),journal_count:Number(totals.journal_count),receivables:money(ar.balance),cash_and_bank:money(cash.balance),balanced:Math.abs(money(totals.total_debits)-money(totals.total_credits))<0.01});}catch(e){res.status(500).json({message:'Could not load accounting overview. Apply the Phase 1 accounting migration first.',error:process.env.NODE_ENV==='development'?e.message:undefined});}});
app.get('/api/accounting/trial-balance',async(req,res)=>{try{const from=req.query.from||'1000-01-01',to=req.query.to||'9999-12-31';const[rows]=await db.query(`SELECT a.account_code,a.account_name,a.account_type,a.normal_balance,COALESCE(x.debit_total,0) debit_total,COALESCE(x.credit_total,0) credit_total,CASE WHEN a.normal_balance='debit' THEN COALESCE(x.debit_total,0)-COALESCE(x.credit_total,0) ELSE COALESCE(x.credit_total,0)-COALESCE(x.debit_total,0) END balance FROM chart_of_accounts a LEFT JOIN (SELECT jl.account_id,SUM(jl.debit) debit_total,SUM(jl.credit) credit_total FROM journal_lines jl JOIN journal_entries je ON je.id=jl.journal_entry_id WHERE je.status='posted' AND je.entry_date BETWEEN ? AND ? GROUP BY jl.account_id) x ON x.account_id=a.id WHERE a.is_active=1 ORDER BY a.account_code`,[from,to]);res.json(rows.map(r=>({...r,debit_total:money(r.debit_total),credit_total:money(r.credit_total),balance:money(r.balance)})));}catch(e){res.status(500).json({message:'Could not generate trial balance',error:process.env.NODE_ENV==='development'?e.message:undefined});}});
app.get('/api/accounting/journal',async(req,res)=>{try{const limit=Math.min(500,Math.max(1,Number(req.query.limit)||100));const[rows]=await db.query(`SELECT je.id,je.entry_number,je.entry_date,je.description,je.source_type,je.source_id,je.status,je.currency,COALESCE(SUM(jl.debit),0) debit_total,COALESCE(SUM(jl.credit),0) credit_total,GROUP_CONCAT(CONCAT(a.account_code,' ',a.account_name,': Dr ',FORMAT(jl.debit,2),' / Cr ',FORMAT(jl.credit,2)) ORDER BY jl.id SEPARATOR ' | ') lines FROM journal_entries je JOIN journal_lines jl ON jl.journal_entry_id=je.id JOIN chart_of_accounts a ON a.id=jl.account_id GROUP BY je.id ORDER BY je.entry_date DESC,je.id DESC LIMIT ?`,[limit]);res.json(rows.map(r=>({...r,debit_total:money(r.debit_total),credit_total:money(r.credit_total)})));}catch(e){res.status(500).json({message:'Could not load journal entries',error:process.env.NODE_ENV==='development'?e.message:undefined});}});
app.get('/api/accounting/ledger/:code',async(req,res)=>{try{const[rows]=await db.query(`SELECT je.entry_number,je.entry_date,je.description,je.source_type,je.source_id,je.status,jl.debit,jl.credit,jl.property_id,jl.tenant_id FROM journal_lines jl JOIN journal_entries je ON je.id=jl.journal_entry_id JOIN chart_of_accounts a ON a.id=jl.account_id WHERE a.account_code=? ORDER BY je.entry_date,je.id,jl.id`,[req.params.code]);let running=0;res.json(rows.map(r=>{running+=Number(r.debit)-Number(r.credit);return {...r,debit:money(r.debit),credit:money(r.credit),running_balance:Math.round(running*100)/100};}));}catch(e){res.status(500).json({message:'Could not load account ledger',error:process.env.NODE_ENV==='development'?e.message:undefined});}});


// ============================================================
// FINANCIAL STATEMENTS & REPORTING — posted double-entry source of truth
// ============================================================
app.get('/api/financial-reports', async (req,res)=>{
  try {
    const dateRe=/^\d{4}-\d{2}-\d{2}$/;
    const from=dateRe.test(String(req.query.from||''))?String(req.query.from):`${new Date().getFullYear()}-01-01`;
    const to=dateRe.test(String(req.query.to||''))?String(req.query.to):new Date().toISOString().slice(0,10);
    const asOf=dateRe.test(String(req.query.as_of||''))?String(req.query.as_of):to;
    if(from>to) return res.status(400).json({message:'Start date must be on or before end date.'});
    const [accounts]=await db.query(`SELECT a.account_code,a.account_name,a.account_type,a.normal_balance,
      COALESCE(SUM(CASE WHEN je.entry_date<=? THEN jl.debit ELSE 0 END),0) debit_total,
      COALESCE(SUM(CASE WHEN je.entry_date<=? THEN jl.credit ELSE 0 END),0) credit_total,
      COALESCE(SUM(CASE WHEN je.entry_date BETWEEN ? AND ? THEN jl.debit ELSE 0 END),0) period_debits,
      COALESCE(SUM(CASE WHEN je.entry_date BETWEEN ? AND ? THEN jl.credit ELSE 0 END),0) period_credits
      FROM chart_of_accounts a LEFT JOIN journal_lines jl ON jl.account_id=a.id LEFT JOIN journal_entries je ON je.id=jl.journal_entry_id AND je.status='posted'
      WHERE a.is_active=1 GROUP BY a.id ORDER BY a.account_code`,[asOf,asOf,from,to,from,to]);
    const n=v=>Math.round(Number(v||0)*100)/100;
    const signed=a=>a.normal_balance==='debit'?n(a.debit_total)-n(a.credit_total):n(a.credit_total)-n(a.debit_total);
    const pl=accounts.filter(a=>['income','expense'].includes(a.account_type)).map(a=>({account_code:a.account_code,account_name:a.account_name,account_type:a.account_type,amount:n(a.account_type==='income'?a.period_credits-a.period_debits:a.period_debits-a.period_credits)}));
    const income=pl.filter(x=>x.account_type==='income').reduce((v,x)=>v+x.amount,0), expenses=pl.filter(x=>x.account_type==='expense').reduce((v,x)=>v+x.amount,0);
    const balance=accounts.filter(a=>['asset','liability','equity'].includes(a.account_type)).map(a=>({account_code:a.account_code,account_name:a.account_name,account_type:a.account_type,balance:signed(a)}));
    const assets=balance.filter(x=>x.account_type==='asset').reduce((v,x)=>v+x.balance,0);
    const liabilities=balance.filter(x=>x.account_type==='liability').reduce((v,x)=>v+x.balance,0);
    const equity=balance.filter(x=>x.account_type==='equity').reduce((v,x)=>v+x.balance,0);
    const retainedEarnings=accounts.filter(a=>['income','expense'].includes(a.account_type)).reduce((v,a)=>v+(a.account_type==='income'?n(a.credit_total)-n(a.debit_total):n(a.debit_total)-n(a.credit_total)),0);
    const cashAccounts=accounts.filter(a=>['1000','1010','1020'].includes(a.account_code));
    const cashOpening=0; // movement report uses period movements; opening balance is derived from the GL as at day before period.
    const [cashOpeningRows]=await db.query(`SELECT COALESCE(SUM(jl.debit-jl.credit),0) balance FROM journal_lines jl JOIN journal_entries je ON je.id=jl.journal_entry_id JOIN chart_of_accounts a ON a.id=jl.account_id WHERE je.status='posted' AND a.account_code IN ('1000','1010','1020') AND je.entry_date< ?`,[from]);
    const [cashMoves]=await db.query(`SELECT a.account_code,a.account_name,COALESCE(SUM(jl.debit),0) inflows,COALESCE(SUM(jl.credit),0) outflows FROM journal_lines jl JOIN journal_entries je ON je.id=jl.journal_entry_id JOIN chart_of_accounts a ON a.id=jl.account_id WHERE je.status='posted' AND a.account_code IN ('1000','1010','1020') AND je.entry_date BETWEEN ? AND ? GROUP BY a.id ORDER BY a.account_code`,[from,to]);
    const cashIn=cashMoves.reduce((v,x)=>v+n(x.inflows),0),cashOut=cashMoves.reduce((v,x)=>v+n(x.outflows),0),cashOpen=n(cashOpeningRows[0].balance);
    const [arRows]=await db.query(`SELECT i.id,i.public_id invoice_number,i.invoice_date,i.due_date,i.amount,t.name tenant_name,p.name property_name,COALESCE(a.allocated,0) allocated, GREATEST(i.amount-COALESCE(a.allocated,0),0) outstanding,DATEDIFF(?,i.due_date) days_overdue
      FROM invoices i LEFT JOIN tenants t ON t.id=i.tenant_id LEFT JOIN properties p ON p.id=i.property_id LEFT JOIN (SELECT invoice_id,SUM(amount) allocated FROM payment_allocations WHERE allocated_at<=? GROUP BY invoice_id) a ON a.invoice_id=i.id
      WHERE i.status NOT IN ('cancelled','void') AND i.due_date<=? AND i.invoice_date<=? AND i.amount>COALESCE(a.allocated,0) ORDER BY i.due_date,i.id`,[asOf,asOf,asOf,asOf]);
    const ar=arRows.map(r=>({...r,amount:n(r.amount),allocated:n(r.allocated),outstanding:n(r.outstanding),age_bucket:r.days_overdue<=0?'Current':r.days_overdue<=30?'1–30 days':r.days_overdue<=60?'31–60 days':r.days_overdue<=90?'61–90 days':'90+ days'}));
    const [apRows]=await db.query(`SELECT b.id,b.public_id,b.invoice_number,b.bill_date,b.due_date,b.amount,b.responsibility,b.status,s.name supplier_name,p.name property_name,DATEDIFF(?,COALESCE(b.due_date,b.bill_date)) days_overdue FROM supplier_bills b LEFT JOIN suppliers s ON s.id=b.supplier_id LEFT JOIN properties p ON p.id=b.property_id WHERE (b.status='approved' OR (b.status='paid' AND b.paid_date>?)) AND b.bill_date<=? ORDER BY COALESCE(b.due_date,b.bill_date),b.id`,[asOf,asOf,asOf]);
    const ap=apRows.map(r=>({...r,amount:n(r.amount),days_overdue:Number(r.days_overdue||0),age_bucket:r.days_overdue<=0?'Current':r.days_overdue<=30?'1–30 days':r.days_overdue<=60?'31–60 days':r.days_overdue<=90?'61–90 days':'90+ days'}));
    const [ledger]=await db.query(`SELECT a.account_code,a.account_name,je.entry_date,je.entry_number,je.description,je.source_type,jl.debit,jl.credit,jl.property_id,jl.tenant_id FROM journal_lines jl JOIN journal_entries je ON je.id=jl.journal_entry_id JOIN chart_of_accounts a ON a.id=jl.account_id WHERE je.status='posted' AND je.entry_date BETWEEN ? AND ? ORDER BY a.account_code,je.entry_date,je.id,jl.id`,[from,to]);
    const [monthlyRows]=await db.query(`SELECT DATE_FORMAT(je.entry_date,'%Y-%m') period,
      COALESCE(SUM(CASE WHEN a.account_type='income' THEN jl.credit-jl.debit ELSE 0 END),0) income,
      COALESCE(SUM(CASE WHEN a.account_type='expense' THEN jl.debit-jl.credit ELSE 0 END),0) expenses
      FROM journal_lines jl JOIN journal_entries je ON je.id=jl.journal_entry_id JOIN chart_of_accounts a ON a.id=jl.account_id
      WHERE je.status='posted' AND je.entry_date BETWEEN ? AND ? AND a.account_type IN ('income','expense') GROUP BY DATE_FORMAT(je.entry_date,'%Y-%m') ORDER BY period`,[from,to]);
    const [propertyRows]=await db.query(`SELECT p.id property_id,p.name property_name,l.name landlord_name,
      COALESCE(SUM(CASE WHEN je.id IS NOT NULL AND a.account_type='income' THEN jl.credit-jl.debit ELSE 0 END),0) income,
      COALESCE(SUM(CASE WHEN je.id IS NOT NULL AND a.account_type='expense' THEN jl.debit-jl.credit ELSE 0 END),0) expenses
      FROM properties p LEFT JOIN landlords l ON l.id=p.landlord_id LEFT JOIN journal_lines jl ON jl.property_id=p.id LEFT JOIN journal_entries je ON je.id=jl.journal_entry_id AND je.status='posted' AND je.entry_date BETWEEN ? AND ? LEFT JOIN chart_of_accounts a ON a.id=jl.account_id AND a.account_type IN ('income','expense') WHERE COALESCE(p.is_deleted,0)=0 GROUP BY p.id ORDER BY p.name`,[from,to]);
    const [landlordRows]=await db.query(`SELECT l.id landlord_id,l.name landlord_name,COALESCE(SUM(r.gross_collected),0) gross_collected,COALESCE(SUM(r.management_fee),0) management_fees,COALESCE(SUM(r.other_deductions),0) deductions,COALESCE(SUM(r.net_remittance),0) net_remitted,COUNT(r.id) statements FROM landlords l LEFT JOIN landlord_remittances r ON r.landlord_id=l.id AND r.status='paid' AND r.period_start>=? AND r.period_end<=? GROUP BY l.id ORDER BY l.name`,[from,to]);
    const [feeRows]=await db.query(`SELECT p.id property_id,p.name property_name,l.name landlord_name,COALESCE(SUM(r.management_fee),0) management_fee,COUNT(r.id) paid_statements FROM landlord_remittances r JOIN properties p ON p.id=r.property_id LEFT JOIN landlords l ON l.id=r.landlord_id WHERE r.status='paid' AND r.paid_date BETWEEN ? AND ? GROUP BY p.id ORDER BY management_fee DESC`,[from,to]);
    res.json({period:{from,to,as_of:asOf},profit_loss:{income:n(income),expenses:n(expenses),net_profit:n(income-expenses),lines:pl,monthly:monthlyRows.map(r=>({...r,income:n(r.income),expenses:n(r.expenses),net_profit:n(r.income)-n(r.expenses)}))},balance_sheet:{assets:n(assets),liabilities:n(liabilities),equity:n(equity),current_period_earnings:n(income-expenses),retained_earnings:n(retainedEarnings),balance_check:n(assets-liabilities-equity-retainedEarnings),lines:balance},cash_flow:{opening_cash:cashOpen,inflows:n(cashIn),outflows:n(cashOut),net_movement:n(cashIn-cashOut),closing_cash:n(cashOpen+cashIn-cashOut),accounts:cashMoves},general_ledger:ledger.map(r=>({...r,debit:n(r.debit),credit:n(r.credit)})),ar_ageing:ar,ap_ageing:ap,property_profitability:propertyRows.map(r=>({...r,income:n(r.income),expenses:n(r.expenses),net_profit:n(r.income)-n(r.expenses)})),landlord_statements:landlordRows.map(r=>({...r,gross_collected:n(r.gross_collected),management_fees:n(r.management_fees),deductions:n(r.deductions),net_remitted:n(r.net_remitted)})),management_fees:feeRows.map(r=>({...r,management_fee:n(r.management_fee)}))});
  } catch(e) { console.error('Financial reports error:',e); res.status(500).json({message:'Could not generate financial reports. Confirm that the accounting, lease, remittance and supplier migrations are installed.',error:process.env.NODE_ENV==='development'?e.message:undefined}); }
});

// ============================================================
// KLEA LEASE MANAGEMENT + TENANT DEPOSIT ACCOUNTING
// These routes run under the existing authenticated admin API gate.
// ============================================================
function kleaSqlDate(value){if(value instanceof Date)return value.toISOString().slice(0,10);return String(value||'').slice(0,10);}
function kleaDate(value){
  const d=new Date(String(value||'').slice(0,10)+'T12:00:00');
  if(Number.isNaN(d.getTime())) throw new Error('A valid date is required.');
  return d.toISOString().slice(0,10);
}
function addKleaMonth(dateValue){
  const d=new Date(String(dateValue).slice(0,10)+'T12:00:00');
  const day=d.getDate(); d.setDate(1); d.setMonth(d.getMonth()+1);
  const last=new Date(d.getFullYear(),d.getMonth()+1,0).getDate(); d.setDate(Math.min(day,last));
  return d.toISOString().slice(0,10);
}
function kleaDepositCashCode(method){const m=String(method||'cash').toLowerCase();return m.includes('mpesa')||m.includes('m-pesa')?'1010':m.includes('bank')?'1020':'1000';}

app.get('/api/leases/setup',async(req,res)=>{
  try{
    // Start from tenants so every active tenant is returned, even if their
    // unit/property link is currently missing. A lease can only be created
    // when the selected tenant has a valid, non-deleted unit and property.
    const [rows]=await db.query(`
      SELECT
        t.id AS tenant_id, t.public_id AS tenant_public_id, t.name AS tenant_name,
        t.email, t.phone, t.unit_id,
        u.unit_code, u.monthly_rate,
        p.id AS property_id, p.public_id AS property_public_id, p.name AS property_name,
        CASE WHEN u.id IS NOT NULL AND p.id IS NOT NULL
                  AND COALESCE(u.is_deleted,0)=0 AND COALESCE(p.is_deleted,0)=0
             THEN 1 ELSE 0 END AS lease_eligible
      FROM tenants t
      LEFT JOIN units u ON u.id=t.unit_id AND COALESCE(u.is_deleted,0)=0
      LEFT JOIN properties p ON p.id=u.property_id AND COALESCE(p.is_deleted,0)=0
      WHERE COALESCE(t.is_deleted,0)=0
      ORDER BY p.name, u.unit_code, t.name
    `);
    res.json(rows);
  }catch(e){
    console.error('Lease tenant setup query failed:',e);
    res.status(500).json({message:'Could not load lease tenant/unit options.',error:process.env.NODE_ENV==='development'?e.message:undefined});
  }
});

app.get('/api/leases',async(req,res)=>{
  try{
    const [rows]=await db.query(`SELECT l.*,t.public_id tenant_public_id,t.name tenant_name,t.email,t.phone,u.unit_code,p.public_id property_public_id,p.name property_name,COALESCE((SELECT SUM(CASE WHEN d.transaction_type='receipt' THEN d.amount WHEN d.transaction_type IN ('refund','deduction') THEN -d.amount ELSE 0 END) FROM tenant_deposit_transactions d WHERE d.tenant_id=l.tenant_id AND (d.lease_id=l.id OR d.lease_id IS NULL)),0) AS deposit_balance FROM leases l JOIN tenants t ON t.id=l.tenant_id JOIN units u ON u.id=l.unit_id JOIN properties p ON p.id=l.property_id ORDER BY FIELD(l.status,'active','draft','expired','terminated'),l.end_date,l.id DESC`);
    res.json(rows.map(r=>({...r,start_date:kleaSqlDate(r.start_date),end_date:r.end_date?kleaSqlDate(r.end_date):null,next_invoice_date:r.next_invoice_date?kleaSqlDate(r.next_invoice_date):null,rent_amount:money(r.rent_amount),deposit_required:money(r.deposit_required),deposit_balance:money(r.deposit_balance)})));
  }catch(e){res.status(500).json({message:'Could not load leases. Apply the Klea Lease & Deposit migration.',error:process.env.NODE_ENV==='development'?e.message:undefined});}
});

app.post('/api/leases',async(req,res)=>{
  const c=await db.getConnection();
  try{
    const tenantId=Number(req.body.tenant_id),start=kleaDate(req.body.start_date),end=req.body.end_date?kleaDate(req.body.end_date):null;
    const rent=money(req.body.rent_amount),deposit=money(req.body.deposit_required),frequency=String(req.body.billing_frequency||'monthly');
    if(!tenantId||rent<=0)return res.status(400).json({message:'Select a tenant and enter a rent amount greater than zero.'});
    if(end&&end<start)return res.status(400).json({message:'Lease end date cannot be earlier than the start date.'});
    if(frequency!=='monthly')return res.status(400).json({message:'Monthly billing is currently supported.'});
    await c.beginTransaction();
    const [tenant]=await c.query(`SELECT t.id,t.unit_id,u.property_id,u.monthly_rate,u.unit_code FROM tenants t JOIN units u ON u.id=t.unit_id WHERE t.id=? AND COALESCE(t.is_deleted,0)=0 AND COALESCE(u.is_deleted,0)=0 FOR UPDATE`,[tenantId]);
    if(!tenant.length){await c.rollback();return res.status(404).json({message:'The selected tenant does not have an active assigned unit.'});}
    const [active]=await c.query(`SELECT id FROM leases WHERE unit_id=? AND status='active' AND (end_date IS NULL OR end_date>=CURDATE()) LIMIT 1 FOR UPDATE`,[tenant[0].unit_id]);
    if(active.length){await c.rollback();return res.status(409).json({message:'This unit already has an active lease. End or terminate the existing lease before creating another.'});}
    const publicId='KLS-'+new Date().getFullYear().toString().slice(-2)+'-'+crypto.randomBytes(4).toString('hex').toUpperCase();
    const billingDay=Math.min(28,Math.max(1,Number(req.body.billing_day)||Number(start.slice(8,10))));
    const nextInvoice=req.body.next_invoice_date?kleaDate(req.body.next_invoice_date):start;
    const [r]=await c.query(`INSERT INTO leases(public_id,lease_number,tenant_id,property_id,unit_id,start_date,end_date,rent_amount,deposit_required,billing_frequency,billing_day,next_invoice_date,status,terms,created_by) VALUES(?,?,?,?,?,?,?,?,?,'monthly',?,?,?,?,?)`,[publicId,String(req.body.lease_number||publicId).slice(0,80),tenantId,tenant[0].property_id,tenant[0].unit_id,start,end,rent,deposit,billingDay,nextInvoice,String(req.body.status||'active')==='draft'?'draft':'active',String(req.body.terms||'').slice(0,5000)||null,req.auth.id]);
    await c.commit();res.status(201).json({message:'Lease created and linked to the tenant, unit and property.',lease_id:r.insertId,public_id:publicId});
  }catch(e){try{await c.rollback();}catch(_){}res.status(500).json({message:'Could not create lease.',error:process.env.NODE_ENV==='development'?e.message:undefined});}finally{c.release();}
});

app.put('/api/leases/:id',async(req,res)=>{
  try{
    const allowed=['draft','active','expired','terminated'],status=String(req.body.status||'').toLowerCase();
    if(!allowed.includes(status))return res.status(400).json({message:'Choose a valid lease status.'});
    const [lease]=await db.query('SELECT id,unit_id FROM leases WHERE id=?',[req.params.id]);if(!lease.length)return res.status(404).json({message:'Lease not found.'});
    if(status==='active'){const [other]=await db.query(`SELECT id FROM leases WHERE unit_id=? AND id<>? AND status='active' AND (end_date IS NULL OR end_date>=CURDATE()) LIMIT 1`,[lease[0].unit_id,req.params.id]);if(other.length)return res.status(409).json({message:'Another active lease already exists for this unit.'});}
    await db.query('UPDATE leases SET status=?,terms=COALESCE(?,terms),end_date=COALESCE(?,end_date) WHERE id=?',[status,req.body.terms===undefined?null:String(req.body.terms).slice(0,5000),req.body.end_date?kleaDate(req.body.end_date):null,req.params.id]);
    res.json({message:'Lease status updated.'});
  }catch(e){res.status(500).json({message:'Could not update lease.',error:process.env.NODE_ENV==='development'?e.message:undefined});}
});

app.post('/api/leases/generate-due-invoices',async(req,res)=>{
  const c=await db.getConnection();
  try{
    const today=kleaDate(req.body.as_of||new Date().toISOString().slice(0,10));
    await c.beginTransaction();
    const [leases]=await c.query(`SELECT * FROM leases WHERE status='active' AND next_invoice_date IS NOT NULL AND next_invoice_date<=? AND (end_date IS NULL OR next_invoice_date<=end_date) ORDER BY next_invoice_date,id FOR UPDATE`,[today]);
    let generated=0,skipped=0;
    for(const l of leases){
      let period=kleaSqlDate(l.next_invoice_date);
      while(period<=today&&(!l.end_date||period<=kleaSqlDate(l.end_date))){
        const [exists]=await c.query('SELECT id FROM lease_invoice_periods WHERE lease_id=? AND period_start=? LIMIT 1',[l.id,period]);
        if(!exists.length){
          const endDate=addKleaMonth(period);const invoicePublicId='INV-'+String(Date.now()).slice(-8)+'-'+crypto.randomBytes(3).toString('hex').toUpperCase();
          const [ir]=await c.query(`INSERT INTO invoices(internal_uuid,public_id,property_id,unit_id,tenant_id,lease_id,invoice_type,item_description,amount,note,invoice_date,due_date,combine_with_other,status) VALUES(?,?,?,?,?,?,'rent',?,?,?,?,?,0,'sent')`,[makeInternalUuid(),invoicePublicId,l.property_id,l.unit_id,l.tenant_id,l.id,`Monthly rent — ${l.lease_number||l.public_id} (${period.slice(0,7)})`,money(l.rent_amount),`Automatically generated from lease ${l.public_id}`,period,period]);
          await c.query('INSERT INTO lease_invoice_periods(lease_id,period_start,period_end,invoice_id) VALUES(?,?,?,?)',[l.id,period,endDate,ir.insertId]);
          await allocateTenantUnappliedPayments(c,Number(l.tenant_id),ir.insertId,money(l.rent_amount));
          await postSourceJournal(c,{entryDate:period,description:`Lease rent invoice ${invoicePublicId}`,sourceType:'invoice',sourceId:ir.insertId,debitCode:'1100',creditCode:'4000',amount:l.rent_amount,propertyId:l.property_id,tenantId:l.tenant_id,createdBy:req.auth.id});
          generated++;
        }else skipped++;
        period=addKleaMonth(period);
      }
      await c.query('UPDATE leases SET next_invoice_date=? WHERE id=?',[period,l.id]);
    }
    await c.commit();res.json({message:'Lease billing schedule processed.',leases_checked:leases.length,invoices_generated:generated,periods_already_processed:skipped,as_of:today});
  }catch(e){try{await c.rollback();}catch(_){}res.status(500).json({message:'Could not generate lease invoices; no partial schedule changes were committed.',error:process.env.NODE_ENV==='development'?e.message:undefined});}finally{c.release();}
});

app.get('/api/deposits',async(req,res)=>{
  try{
    const [balances]=await db.query(`SELECT t.id tenant_id,t.public_id tenant_public_id,t.name tenant_name,t.email,t.phone,t.deposit_opening_balance AS legacy_deposit,p.id property_id,p.name property_name,u.unit_code,COALESCE((SELECT SUM(CASE WHEN d.transaction_type='receipt' THEN d.amount WHEN d.transaction_type IN ('refund','deduction') THEN -d.amount ELSE 0 END) FROM tenant_deposit_transactions d WHERE d.tenant_id=t.id),0) deposit_balance FROM tenants t LEFT JOIN units u ON u.id=t.unit_id LEFT JOIN properties p ON p.id=u.property_id WHERE COALESCE(t.is_deleted,0)=0 ORDER BY t.name`);
    const [transactions]=await db.query(`SELECT d.*,t.name tenant_name,t.public_id tenant_public_id,l.public_id lease_public_id,p.name property_name FROM tenant_deposit_transactions d JOIN tenants t ON t.id=d.tenant_id LEFT JOIN leases l ON l.id=d.lease_id LEFT JOIN properties p ON p.id=d.property_id ORDER BY d.transaction_date DESC,d.id DESC LIMIT 300`);
    const [summary]=await db.query(`SELECT COALESCE(SUM(CASE WHEN transaction_type='receipt' THEN amount WHEN transaction_type IN ('refund','deduction') THEN -amount ELSE 0 END),0) total_held,COALESCE(SUM(CASE WHEN transaction_type='receipt' THEN amount ELSE 0 END),0) total_received,COALESCE(SUM(CASE WHEN transaction_type='refund' THEN amount ELSE 0 END),0) total_refunded,COALESCE(SUM(CASE WHEN transaction_type='deduction' THEN amount ELSE 0 END),0) total_deducted FROM tenant_deposit_transactions`);
    res.json({balances:balances.map(x=>({...x,deposit_balance:money(x.deposit_balance),legacy_deposit:money(x.legacy_deposit)})),transactions:transactions.map(x=>({...x,transaction_date:kleaSqlDate(x.transaction_date)})),summary:{total_held:money(summary[0].total_held),total_received:money(summary[0].total_received),total_refunded:money(summary[0].total_refunded),total_deducted:money(summary[0].total_deducted)}});
  }catch(e){res.status(500).json({message:'Could not load tenant deposit ledger. Apply the Klea Lease & Deposit migration.',error:process.env.NODE_ENV==='development'?e.message:undefined});}
});

app.post('/api/deposits',async(req,res)=>{
  const c=await db.getConnection();
  try{
    const tenantId=Number(req.body.tenant_id),type=String(req.body.transaction_type||'').toLowerCase(),amount=money(req.body.amount),date=kleaDate(req.body.transaction_date||new Date().toISOString().slice(0,10));
    if(!tenantId||!['receipt','refund','deduction'].includes(type)||amount<=0)return res.status(400).json({message:'Select a tenant, a valid deposit action and an amount greater than zero.'});
    await c.beginTransaction();
    const [tenant]=await c.query(`SELECT t.id,t.unit_id,t.deposit_opening_balance,u.property_id FROM tenants t LEFT JOIN units u ON u.id=t.unit_id WHERE t.id=? AND COALESCE(t.is_deleted,0)=0 FOR UPDATE`,[tenantId]);
    if(!tenant.length){await c.rollback();return res.status(404).json({message:'Tenant not found.'});}
    const [bal]=await c.query(`SELECT COALESCE(SUM(CASE WHEN transaction_type='receipt' THEN amount WHEN transaction_type IN ('refund','deduction') THEN -amount ELSE 0 END),0) balance FROM tenant_deposit_transactions WHERE tenant_id=?`,[tenantId]);
    const current=money(bal[0].balance);
    if(type!=='receipt'&&amount>current+0.001){await c.rollback();return res.status(409).json({message:`The action exceeds the tenant's available deposit balance of KES ${current.toFixed(2)}.`});}
    const leaseId=req.body.lease_id?Number(req.body.lease_id):null;
    if(leaseId){const [l]=await c.query('SELECT id FROM leases WHERE id=? AND tenant_id=?',[leaseId,tenantId]);if(!l.length){await c.rollback();return res.status(400).json({message:'The selected lease does not belong to this tenant.'});}}
    const publicId='KDP-'+new Date().getFullYear().toString().slice(-2)+'-'+crypto.randomBytes(4).toString('hex').toUpperCase();
    const [r]=await c.query(`INSERT INTO tenant_deposit_transactions(public_id,tenant_id,property_id,lease_id,transaction_type,amount,transaction_date,payment_method,reference,reason,notes,created_by) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,[publicId,tenantId,tenant[0].property_id||null,leaseId,type,amount,date,String(req.body.payment_method||'Cash').slice(0,40),String(req.body.reference||'').slice(0,120)||null,String(req.body.reason||'').slice(0,255)||null,String(req.body.notes||'').slice(0,3000)||null,req.auth.id]);
    if(type==='receipt'){
      await postSourceJournal(c,{entryDate:date,description:`Tenant deposit receipt ${publicId}`,sourceType:'tenant_deposit',sourceId:r.insertId,debitCode:kleaDepositCashCode(req.body.payment_method),creditCode:'2100',amount,propertyId:tenant[0].property_id,tenantId,createdBy:req.auth.id});
    }else if(type==='refund'){
      await postSourceJournal(c,{entryDate:date,description:`Tenant deposit refund ${publicId}`,sourceType:'tenant_deposit',sourceId:r.insertId,debitCode:'2100',creditCode:kleaDepositCashCode(req.body.payment_method),amount,propertyId:tenant[0].property_id,tenantId,createdBy:req.auth.id});
    }else{
      const against=String(req.body.deduction_type||'damage')==='rent_arrears'?'1100':'4300';
      await postSourceJournal(c,{entryDate:date,description:`Tenant deposit deduction ${publicId}: ${String(req.body.reason||'').slice(0,120)}`,sourceType:'tenant_deposit',sourceId:r.insertId,debitCode:'2100',creditCode:against,amount,propertyId:tenant[0].property_id,tenantId,createdBy:req.auth.id});
    }
    const nextBalance=Math.round((current+(type==='receipt'?amount:-amount))*100)/100;
    // Keep legacy opening deposits distinct, while keeping the existing CRM deposit field current for its other screens.
    await c.query('UPDATE tenants SET deposit=? WHERE id=?',[Math.round((money(tenant[0].deposit_opening_balance)+nextBalance)*100)/100,tenantId]);
    await c.commit();res.status(201).json({message:'Tenant deposit transaction recorded and posted to the general ledger.',transaction_id:r.insertId,public_id:publicId,deposit_balance:nextBalance});
  }catch(e){try{await c.rollback();}catch(_){}res.status(500).json({message:'Could not record tenant deposit transaction.',error:process.env.NODE_ENV==='development'?e.message:undefined});}finally{c.release();}
});


// ============================================================
// LANDLORD REMITTANCES & MANAGEMENT FEES
// Remittances are property/month scoped and posted once, on payout.
// ============================================================
app.get('/api/landlord-remittances/setup', async (req,res)=>{
  try {
    const [properties]=await db.query(`SELECT p.id property_id,p.public_id property_public_id,p.name property_name,p.landlord_id,l.name landlord_name,l.public_id landlord_public_id,p.management_fee_type,p.management_fee_value,
      (SELECT COUNT(*) FROM units u WHERE u.property_id=p.id AND COALESCE(u.is_deleted,0)=0 AND LOWER(COALESCE(u.status,''))='occupied') occupied_units
      FROM properties p LEFT JOIN landlords l ON l.id=p.landlord_id WHERE COALESCE(p.is_deleted,0)=0 ORDER BY p.name`);
    const [remittances]=await db.query(`SELECT r.*,p.name property_name,p.public_id property_public_id,l.name landlord_name,l.public_id landlord_public_id FROM landlord_remittances r JOIN properties p ON p.id=r.property_id LEFT JOIN landlords l ON l.id=p.landlord_id ORDER BY r.period_start DESC,r.id DESC LIMIT 300`);
    const [[summary]]=await db.query(`SELECT COALESCE(SUM(CASE WHEN status='paid' THEN gross_collected ELSE 0 END),0) gross_paid,COALESCE(SUM(CASE WHEN status='paid' THEN management_fee ELSE 0 END),0) fees_earned,COALESCE(SUM(CASE WHEN status='paid' THEN net_remittance ELSE 0 END),0) remitted,COALESCE(SUM(CASE WHEN status IN ('draft','approved') THEN net_remittance ELSE 0 END),0) pending FROM landlord_remittances`);
    res.json({properties,remittances,summary:Object.fromEntries(Object.entries(summary).map(([k,v])=>[k,money(v)]))});
  } catch(e){res.status(500).json({message:'Could not load landlord remittance workspace.',error:process.env.NODE_ENV==='development'?e.message:undefined});}
});

app.put('/api/landlord-remittances/fee-settings/:propertyId', async(req,res)=>{
  try {
    const type=String(req.body.management_fee_type||'').toLowerCase();
    const value=money(req.body.management_fee_value);
    if(!['fixed','percentage','per_unit','airbnb_percentage'].includes(type)) return res.status(400).json({message:'Choose a valid management fee structure.'});
    if(value<0 || (['percentage','airbnb_percentage'].includes(type)&&value>100)) return res.status(400).json({message:'Fee value must be non-negative; percentage fees cannot exceed 100%.'});
    const [r]=await db.query('UPDATE properties SET management_fee_type=?,management_fee_value=? WHERE id=? AND COALESCE(is_deleted,0)=0',[type,value,req.params.propertyId]);
    const [saved]=await db.query('SELECT id property_id,management_fee_type,management_fee_value FROM properties WHERE id=? AND COALESCE(is_deleted,0)=0',[req.params.propertyId]);
    if(!saved.length)return res.status(404).json({message:'Property not found.'});
    res.setHeader('Cache-Control','no-store');
    res.json({message:'Management fee settings saved and verified.',settings:{...saved[0],management_fee_value:money(saved[0].management_fee_value)}});
  }catch(e){res.status(500).json({message:'Could not save management fee settings.',error:process.env.NODE_ENV==='development'?e.message:undefined});}
});

app.post('/api/landlord-remittances', async(req,res)=>{
  const c=await db.getConnection();
  try {
    const propertyId=Number(req.body.property_id),periodStart=kleaDate(req.body.period_start),periodEnd=kleaDate(req.body.period_end);
    if(!propertyId||!periodStart||!periodEnd||periodEnd<periodStart)return res.status(400).json({message:'Select a property and a valid statement period.'});
    await c.beginTransaction();
    const [props]=await c.query(`SELECT p.id,p.landlord_id,p.management_fee_type,p.management_fee_value,p.name,l.name landlord_name FROM properties p LEFT JOIN landlords l ON l.id=p.landlord_id WHERE p.id=? AND COALESCE(p.is_deleted,0)=0 FOR UPDATE`,[propertyId]);
    if(!props.length){await c.rollback();return res.status(404).json({message:'Property not found.'});}
    const p=props[0];
    const [existing]=await c.query('SELECT id,status FROM landlord_remittances WHERE property_id=? AND period_start=? AND period_end=? LIMIT 1',[propertyId,periodStart,periodEnd]);
    if(existing.length){await c.rollback();return res.status(409).json({message:`A remittance already exists for this property and period (${existing[0].status}).`,remittance_id:existing[0].id});}
    const [collected]=await c.query(`SELECT COALESCE(SUM(pay.amount),0) gross_collected,COUNT(DISTINCT pay.id) payment_count FROM payments pay JOIN tenants t ON t.id=pay.tenant_id JOIN units u ON u.id=t.unit_id WHERE u.property_id=? AND pay.payment_date>=? AND pay.payment_date<=? AND COALESCE(t.is_deleted,0)=0 AND COALESCE(u.is_deleted,0)=0`,[propertyId,periodStart,periodEnd]);
    const gross=money(collected[0].gross_collected),feeValue=money(p.management_fee_value),type=String(p.management_fee_type||'per_unit').toLowerCase();
    const [units]=await c.query(`SELECT COUNT(*) occupied FROM units WHERE property_id=? AND COALESCE(is_deleted,0)=0 AND LOWER(COALESCE(status,''))='occupied'`,[propertyId]);
    let fee=type==='fixed'?feeValue:(type==='per_unit'?feeValue*Number(units[0].occupied):gross*feeValue/100);
    fee=Math.min(gross,Math.round(fee*100)/100);
    const [supplierDeductions]=await c.query(`SELECT id,public_id,supplier_name,invoice_number,amount FROM supplier_bills WHERE property_id=? AND responsibility='landlord' AND status IN ('approved','paid') AND deducted_remittance_id IS NULL AND bill_date BETWEEN ? AND ? ORDER BY bill_date,id FOR UPDATE`,[propertyId,periodStart,periodEnd]);
    const deductions=Math.round(supplierDeductions.reduce((n,b)=>n+money(b.amount),0)*100)/100;
    const net=Math.max(0,Math.round((gross-fee-deductions)*100)/100);
    if(fee+deductions>gross+0.001) throw new Error('Management fees and approved landlord expenses exceed rent collected. Review the property statement before proceeding.');
    const publicId='KLR-'+new Date().getFullYear().toString().slice(-2)+'-'+crypto.randomBytes(4).toString('hex').toUpperCase();
    const [r]=await c.query(`INSERT INTO landlord_remittances(public_id,property_id,landlord_id,period_start,period_end,gross_collected,management_fee_type,management_fee_rate,management_fee,other_deductions,net_remittance,payment_count,status,created_by) VALUES(?,?,?,?,?,?,?,?,?,?,?,?, 'draft',?)`,[publicId,propertyId,p.landlord_id,periodStart,periodEnd,gross,type,feeValue,fee,deductions,net,Number(collected[0].payment_count),req.auth.id]);
    await c.query(`INSERT INTO landlord_remittance_lines(remittance_id,line_type,description,amount) VALUES(?,?,?,?),(?,?,?,?),(?,?,?,?)`,[r.insertId,'gross_rent','Rent payments collected during statement period',gross,r.insertId,'management_fee',`Management fee (${type.replace('_',' ')})`,fee,r.insertId,'supplier_deduction','Approved landlord-responsibility supplier expenses',deductions]);
    for(const bill of supplierDeductions) await c.query('UPDATE supplier_bills SET deducted_remittance_id=? WHERE id=? AND deducted_remittance_id IS NULL',[r.insertId,bill.id]);
    await c.commit();res.status(201).json({message:'Draft landlord statement created with approved supplier deductions. Review and approve it before recording payment.',remittance_id:r.insertId,public_id:publicId,gross_collected:gross,management_fee:fee,other_deductions:deductions,net_remittance:net,payment_count:Number(collected[0].payment_count),deduction_count:supplierDeductions.length});
  }catch(e){try{await c.rollback();}catch(_){}res.status(500).json({message:'Could not prepare landlord remittance.',error:process.env.NODE_ENV==='development'?e.message:undefined});}finally{c.release();}
});

app.post('/api/landlord-remittances/:id/approve',async(req,res)=>{
  try{const [r]=await db.query(`UPDATE landlord_remittances SET status='approved',approved_by=?,approved_at=NOW() WHERE id=? AND status='draft'`,[req.auth.id,req.params.id]);if(!r.affectedRows)return res.status(409).json({message:'Only draft remittances can be approved.'});res.json({message:'Landlord remittance approved.'});}
  catch(e){res.status(500).json({message:'Could not approve remittance.',error:process.env.NODE_ENV==='development'?e.message:undefined});}
});

app.post('/api/landlord-remittances/:id/pay',async(req,res)=>{
  const c=await db.getConnection();
  try{
    const method=String(req.body.payment_method||'Bank').toLowerCase(),cashCode=method.includes('mpesa')?'1010':(method.includes('cash')?'1000':'1020');
    const paidDate=kleaDate(req.body.paid_date||new Date().toISOString().slice(0,10));
    const reference=String(req.body.payment_reference||'').trim().slice(0,120)||null;
    await c.beginTransaction();
    const [rows]=await c.query(`SELECT * FROM landlord_remittances WHERE id=? FOR UPDATE`,[req.params.id]);
    if(!rows.length){await c.rollback();return res.status(404).json({message:'Remittance not found.'});}
    const r=rows[0];if(r.status!=='approved'){await c.rollback();return res.status(409).json({message:'Approve this remittance before recording payment.'});}
    const gross=money(r.gross_collected),fee=money(r.management_fee),net=money(r.net_remittance);
    if(gross>0) await insertJournal(c,{entryDate:paidDate,description:`Rent collection reclassified as landlord funds — ${r.public_id}`,sourceType:'landlord_rent_reclass',sourceId:r.id,debitCode:'4000',creditCode:'2200',amount:gross,propertyId:r.property_id,createdBy:req.auth.id});
    if(fee>0) await insertJournal(c,{entryDate:paidDate,description:`Management fee earned — ${r.public_id}`,sourceType:'management_fee',sourceId:r.id,debitCode:'2200',creditCode:'4400',amount:fee,propertyId:r.property_id,createdBy:req.auth.id});
    if(net>0) await insertJournal(c,{entryDate:paidDate,description:`Landlord remittance paid — ${r.public_id}`,sourceType:'landlord_remittance',sourceId:r.id,debitCode:'2200',creditCode:cashCode,amount:net,propertyId:r.property_id,createdBy:req.auth.id});
    await c.query(`UPDATE landlord_remittances SET status='paid',payment_method=?,payment_reference=?,paid_date=?,paid_by=?,paid_at=NOW() WHERE id=?`,[req.body.payment_method||'Bank',reference,paidDate,req.auth.id,r.id]);
    await c.commit();res.json({message:'Landlord remittance marked paid and all three accounting entries posted.',public_id:r.public_id,gross_collected:gross,management_fee:fee,net_remittance:net});
  }catch(e){try{await c.rollback();}catch(_){}res.status(500).json({message:'Could not post landlord remittance payment.',error:process.env.NODE_ENV==='development'?e.message:undefined});}finally{c.release();}
});


// ============================================================
// SUPPLIERS & ACCOUNTS PAYABLE
// Landlord-responsibility bills reduce landlord payable when approved;
// management-company bills are recorded as Klea operating expenses.
// ============================================================
app.get('/api/suppliers/setup',async(req,res)=>{try{
 const [suppliers]=await db.query(`SELECT id,public_id,name,contact_name,email,phone,tax_pin,address,status FROM suppliers ORDER BY name`);
 const [properties]=await db.query(`SELECT id property_id,name property_name,landlord_id FROM properties WHERE COALESCE(is_deleted,0)=0 ORDER BY name`);
 const [bills]=await db.query(`SELECT b.*,p.name property_name,s.name supplier_name FROM supplier_bills b LEFT JOIN properties p ON p.id=b.property_id LEFT JOIN suppliers s ON s.id=b.supplier_id ORDER BY b.bill_date DESC,b.id DESC LIMIT 500`);
 const [[summary]]=await db.query(`SELECT COUNT(*) bill_count,COALESCE(SUM(CASE WHEN status='approved' THEN amount ELSE 0 END),0) approved_total,COALESCE(SUM(CASE WHEN status='paid' THEN amount ELSE 0 END),0) paid_total,COALESCE(SUM(CASE WHEN status IN ('approved','paid') AND responsibility='landlord' AND deducted_remittance_id IS NULL THEN amount ELSE 0 END),0) awaiting_deduction FROM supplier_bills`);
 res.setHeader('Cache-Control','no-store');res.json({suppliers,properties,bills,summary});
 }catch(e){res.status(500).json({message:'Could not load suppliers and payables. Apply the supplier migration first.',error:process.env.NODE_ENV==='development'?e.message:undefined});}});
app.post('/api/suppliers',async(req,res)=>{try{
 const name=String(req.body.name||'').trim();if(!name)return res.status(400).json({message:'Supplier name is required.'});
 const publicId='KLS-'+new Date().getFullYear().toString().slice(-2)+'-'+crypto.randomBytes(4).toString('hex').toUpperCase();
 const [r]=await db.query(`INSERT INTO suppliers(public_id,name,contact_name,email,phone,tax_pin,address,status) VALUES(?,?,?,?,?,?,?,'active')`,[publicId,name,String(req.body.contact_name||'').trim()||null,normalizeEmail(req.body.email),normalizePhone(req.body.phone),String(req.body.tax_pin||'').trim()||null,String(req.body.address||'').trim()||null]);
 res.status(201).json({message:'Supplier created.',supplier_id:r.insertId,public_id:publicId});
 }catch(e){res.status(500).json({message:'Could not create supplier.',error:process.env.NODE_ENV==='development'?e.message:undefined});}});
app.post('/api/supplier-bills',async(req,res)=>{const c=await db.getConnection();try{
 const supplierId=Number(req.body.supplier_id),propertyId=Number(req.body.property_id),amount=money(req.body.amount),billDate=kleaDate(req.body.bill_date),responsibility=String(req.body.responsibility||'landlord');
 if(!supplierId||!propertyId||!(amount>0)||!billDate||!['landlord','management_company'].includes(responsibility))return res.status(400).json({message:'Supplier, property, valid bill date, responsibility and positive amount are required.'});
 await c.beginTransaction();const [dupe]=await c.query('SELECT id FROM supplier_bills WHERE supplier_id=? AND invoice_number=? AND invoice_number IS NOT NULL LIMIT 1',[supplierId,String(req.body.invoice_number||'').trim()||null]);if(dupe.length){await c.rollback();return res.status(409).json({message:'This supplier invoice number has already been recorded.'});}
 const publicId='KLB-'+new Date().getFullYear().toString().slice(-2)+'-'+crypto.randomBytes(4).toString('hex').toUpperCase();
 const [r]=await c.query(`INSERT INTO supplier_bills(public_id,supplier_id,property_id,invoice_number,description,category,amount,bill_date,due_date,responsibility,status,created_by) VALUES(?,?,?,?,?,?,?,?,?,?,'draft',?)`,[publicId,supplierId,propertyId,String(req.body.invoice_number||'').trim()||null,String(req.body.description||'').trim(),String(req.body.category||'Other'),amount,billDate,kleaDate(req.body.due_date)||null,responsibility,req.auth.id]);
 await c.commit();res.status(201).json({message:'Supplier bill saved as draft. It must be approved before affecting accounts payable or landlord statements.',bill_id:r.insertId,public_id:publicId});
 }catch(e){try{await c.rollback();}catch(_){}res.status(500).json({message:'Could not save supplier bill.',error:process.env.NODE_ENV==='development'?e.message:undefined});}finally{c.release();}});
app.post('/api/supplier-bills/:id/approve',async(req,res)=>{const c=await db.getConnection();try{
 await c.beginTransaction();const [rows]=await c.query(`SELECT b.*,s.name supplier_name FROM supplier_bills b JOIN suppliers s ON s.id=b.supplier_id WHERE b.id=? FOR UPDATE`,[req.params.id]);if(!rows.length){await c.rollback();return res.status(404).json({message:'Supplier bill not found.'});}const b=rows[0];if(b.status!=='draft'){await c.rollback();return res.status(409).json({message:'Only draft supplier bills can be approved.'});}
 const debit=b.responsibility==='landlord'?'2200':(String(b.category).toLowerCase().includes('maint')||String(b.category).toLowerCase().includes('repair')?'5100':(String(b.category).toLowerCase().includes('util')?'5200':'5000'));
 await insertJournal(c,{entryDate:b.bill_date,description:`Supplier bill ${b.public_id} — ${b.supplier_name}`,sourceType:'supplier_bill',sourceId:b.id,debitCode:debit,creditCode:'2000',amount:b.amount,propertyId:b.property_id,createdBy:req.auth.id});
 await c.query(`UPDATE supplier_bills SET status='approved',approved_by=?,approved_at=NOW() WHERE id=?`,[req.auth.id,b.id]);await c.commit();res.json({message:b.responsibility==='landlord'?'Bill approved. Landlord payable has been reduced and supplier payable created.':'Bill approved and recorded as a Klea operating expense payable.'});
 }catch(e){try{await c.rollback();}catch(_){}res.status(500).json({message:'Could not approve supplier bill.',error:process.env.NODE_ENV==='development'?e.message:undefined});}finally{c.release();}});
app.post('/api/supplier-bills/:id/pay',async(req,res)=>{const c=await db.getConnection();try{
 const method=String(req.body.payment_method||'Bank'),m=method.toLowerCase(),cashCode=m.includes('mpesa')?'1010':(m.includes('cash')?'1000':'1020'),paidDate=kleaDate(req.body.paid_date)||new Date().toISOString().slice(0,10),reference=String(req.body.payment_reference||'').trim().slice(0,120)||null;
 await c.beginTransaction();const [rows]=await c.query('SELECT * FROM supplier_bills WHERE id=? FOR UPDATE',[req.params.id]);if(!rows.length){await c.rollback();return res.status(404).json({message:'Supplier bill not found.'});}const b=rows[0];if(b.status!=='approved'){await c.rollback();return res.status(409).json({message:'Only approved unpaid supplier bills can be paid.'});}
 await insertJournal(c,{entryDate:paidDate,description:`Supplier bill payment ${b.public_id}`,sourceType:'supplier_bill_payment',sourceId:b.id,debitCode:'2000',creditCode:cashCode,amount:b.amount,propertyId:b.property_id,createdBy:req.auth.id});
 await c.query(`UPDATE supplier_bills SET status='paid',payment_method=?,payment_reference=?,paid_date=?,paid_by=?,paid_at=NOW() WHERE id=?`,[method,reference,paidDate,req.auth.id,b.id]);await c.commit();res.json({message:'Supplier bill paid and Accounts Payable cleared.'});
 }catch(e){try{await c.rollback();}catch(_){}res.status(500).json({message:'Could not record supplier payment.',error:process.env.NODE_ENV==='development'?e.message:undefined});}finally{c.release();}});

// ============================================================
// BANK RECONCILIATION & CASH MANAGEMENT
// CSV import is review-first: imports never create duplicate accounting
// entries. Matches link statement lines to existing posted CRM transactions.
// ============================================================
function bankCsvParse(text){
  const rows=[];let row=[],cell='',quoted=false;const input=String(text||'').replace(/^\uFEFF/,'');
  for(let i=0;i<input.length;i++){const ch=input[i];if(ch==='"'){if(quoted&&input[i+1]==='"'){cell+='"';i++;}else quoted=!quoted;}else if(ch===','&&!quoted){row.push(cell.trim());cell='';}else if((ch==='\n'||ch==='\r')&&!quoted){if(ch==='\r'&&input[i+1]==='\n')i++;row.push(cell.trim());if(row.some(x=>x!==''))rows.push(row);row=[];cell='';}else cell+=ch;}
  row.push(cell.trim());if(row.some(x=>x!==''))rows.push(row);if(rows.length<2)throw new Error('CSV must contain a header row and at least one transaction.');
  const headers=rows.shift().map(h=>h.toLowerCase().replace(/[^a-z0-9]/g,''));
  const pick=(r,names)=>{for(const n of names){const i=headers.indexOf(n);if(i>=0&&r[i]!==undefined&&r[i]!=='')return r[i];}return '';};
  const parseAmount=v=>{const n=Number(String(v||'').replace(/[\s,]/g,'').replace(/[()]/g,''));return Number.isFinite(n)?Math.abs(n):0;};
  return rows.map((r,i)=>{const date=pick(r,['date','transactiondate','valuedate','completiontime','completedate','time']);const desc=pick(r,['description','details','narration','transactiondetails','remarks','paybilldetails']);const ref=pick(r,['reference','transactionid','receiptno','receipt','transid','mpesacod','code']);let debit=parseAmount(pick(r,['debit','debitamount','withdrawal','withdrawn','moneyout','paidout'])),credit=parseAmount(pick(r,['credit','creditamount','deposit','moneyin','paidin']));const raw=pick(r,['amount','transactionamount','value']);if(!debit&&!credit&&raw){const n=Number(String(raw).replace(/[\s,]/g,''));if(Number.isFinite(n)){if(n<0)debit=Math.abs(n);else credit=n;}}if(!debit&&!credit)throw new Error(`Row ${i+2}: transaction amount/debit/credit is missing or invalid.`);const iso=(()=>{const raw=String(date||'').trim();let m=raw.match(/^(\d{1,2})[\/.-](\d{1,2})[\/.-](\d{4})/);if(m){const a=Number(m[1]),b=Number(m[2]),y=m[3];const day=a>12?a:b>12?b:a,month=a>12?b:b>12?a:b;const mm=String(month).padStart(2,'0'),dd=String(day).padStart(2,'0');return `${y}-${mm}-${dd}`;}const d=new Date(raw);return Number.isNaN(d.getTime())?'':d.toISOString().slice(0,10);})();if(!/^\d{4}-\d{2}-\d{2}$/.test(iso))throw new Error(`Row ${i+2}: could not read transaction date '${date}'. Use YYYY-MM-DD or a recognised date format.`);return {transaction_date:iso,description:String(desc||'Statement transaction').slice(0,500),reference:String(ref||'').slice(0,120),debit,credit,balance:parseAmount(pick(r,['balance','runningbalance','availablebalance']))||null};});
}
function bankNorm(v){return String(v||'').toLowerCase().replace(/[^a-z0-9]/g,'');}
async function bankMatchCandidates(connection,tx,accountType){
  const amount=money(tx.credit||tx.debit),date=tx.transaction_date,ref=bankNorm(tx.reference);
  if(tx.credit>0){
    const [payments]=await connection.query(`SELECT p.id,p.amount,p.payment_date,p.payment_method,t.name party_name,'tenant_payment' source_type FROM payments p JOIN tenants t ON t.id=p.tenant_id WHERE ABS(p.amount-?)<0.01 AND p.payment_date BETWEEN DATE_SUB(?,INTERVAL 3 DAY) AND DATE_ADD(?,INTERVAL 3 DAY) AND LOWER(COALESCE(p.payment_method,'')) LIKE ? AND NOT EXISTS(SELECT 1 FROM bank_statement_transactions bt WHERE bt.matched_source_type='tenant_payment' AND bt.matched_source_id=p.id AND bt.match_status='matched') ORDER BY ABS(DATEDIFF(p.payment_date,?)),p.id LIMIT 20`,[amount,date,date,accountType==='mpesa'?'%mpesa%':'%bank%',date]);
    return payments.map(x=>({...x,confidence:payments.length===1?'review':'possible',match_label:`Tenant payment #${x.id} — ${x.party_name}`}));
  }
  const [suppliers]=await connection.query(`SELECT b.id,b.amount,b.paid_date transaction_date,b.payment_reference reference,s.name party_name,'supplier_payment' source_type FROM supplier_bills b JOIN suppliers s ON s.id=b.supplier_id WHERE b.status='paid' AND ABS(b.amount-?)<0.01 AND b.paid_date BETWEEN DATE_SUB(?,INTERVAL 3 DAY) AND DATE_ADD(?,INTERVAL 3 DAY) AND LOWER(COALESCE(b.payment_method,'')) LIKE ? AND NOT EXISTS(SELECT 1 FROM bank_statement_transactions bt WHERE bt.matched_source_type='supplier_payment' AND bt.matched_source_id=b.id AND bt.match_status='matched') ORDER BY b.id LIMIT 20`,[amount,date,date,accountType==='mpesa'?'%mpesa%':'%bank%']);
  const [remits]=await connection.query(`SELECT r.id,r.net_remittance amount,r.paid_date transaction_date,r.payment_reference reference,l.name party_name,'landlord_remittance' source_type FROM landlord_remittances r LEFT JOIN landlords l ON l.id=r.landlord_id WHERE r.status='paid' AND ABS(r.net_remittance-?)<0.01 AND r.paid_date BETWEEN DATE_SUB(?,INTERVAL 3 DAY) AND DATE_ADD(?,INTERVAL 3 DAY) AND LOWER(COALESCE(r.payment_method,'')) LIKE ? AND NOT EXISTS(SELECT 1 FROM bank_statement_transactions bt WHERE bt.matched_source_type='landlord_remittance' AND bt.matched_source_id=r.id AND bt.match_status='matched') ORDER BY r.id LIMIT 20`,[amount,date,date,accountType==='mpesa'?'%mpesa%':'%bank%']);
  let all=[...suppliers,...remits];if(ref)all=all.sort((a,b)=>(bankNorm(b.reference)===ref?1:0)-(bankNorm(a.reference)===ref?1:0));
  return all.map(x=>({...x,confidence:(ref&&bankNorm(x.reference)===ref)?'high':(all.length===1?'review':'possible'),match_label:`${x.source_type==='supplier_payment'?'Supplier payment':'Landlord remittance'} #${x.id} — ${x.party_name||'—'}`}));
}
app.get('/api/bank-reconciliation/setup',async(req,res)=>{try{
 const [accounts]=await db.query(`SELECT id,account_name,account_code FROM chart_of_accounts WHERE account_code IN ('1010','1020') AND is_active=1 ORDER BY account_code`);
 const [batches]=await db.query(`SELECT b.*,a.account_name,a.account_code,b.duplicates_skipped duplicate_count,(SELECT COUNT(*) FROM bank_statement_transactions t WHERE t.batch_id=b.id) transaction_count,(SELECT COUNT(*) FROM bank_statement_transactions t WHERE t.batch_id=b.id AND t.match_status='matched') matched_count,(SELECT COUNT(*) FROM bank_statement_transactions t WHERE t.batch_id=b.id AND t.match_status='duplicate') duplicate_rows FROM bank_statement_batches b JOIN chart_of_accounts a ON a.id=b.gl_account_id ORDER BY b.statement_end DESC,b.id DESC LIMIT 100`);
 const [recent]=await db.query(`SELECT t.*,b.statement_name,b.source_type,b.currency FROM bank_statement_transactions t JOIN bank_statement_batches b ON b.id=t.batch_id WHERE t.match_status IN ('unmatched','review') ORDER BY t.transaction_date DESC,t.id DESC LIMIT 150`);
 res.setHeader('Cache-Control','no-store');res.json({accounts,batches,unmatched:recent});
 }catch(e){res.status(500).json({message:'Could not load bank reconciliation workspace. Apply the bank reconciliation migration first.',error:process.env.NODE_ENV==='development'?e.message:undefined});}});
app.post('/api/bank-reconciliation/import',async(req,res)=>{const c=await db.getConnection();try{
 const source=String(req.body.source_type||'bank').toLowerCase(),accountId=Number(req.body.gl_account_id),name=String(req.body.statement_name||'').trim(),csv=String(req.body.csv_text||'');if(!['bank','mpesa'].includes(source)||!accountId||!name||!csv)return res.status(400).json({message:'Choose source, cash/bank GL account, statement name and paste the CSV contents.'});
 const rows=bankCsvParse(csv);if(rows.length>10000)return res.status(413).json({message:'A statement import is limited to 10,000 transactions per batch.'});
 await c.beginTransaction();const [acc]=await c.query(`SELECT id,account_code FROM chart_of_accounts WHERE id=? AND account_code IN ('1010','1020') AND is_active=1`,[accountId]);if(!acc.length){await c.rollback();return res.status(400).json({message:'Select an active M-Pesa Clearing (1010) or Bank Accounts (1020) ledger account.'});}if((source==='mpesa'&&acc[0].account_code!=='1010')||(source==='bank'&&acc[0].account_code!=='1020')){await c.rollback();return res.status(400).json({message:source==='mpesa'?'M-Pesa statements must use M-Pesa Clearing (1010).':'Bank statements must use Bank Accounts (1020).'});}
 const dates=rows.map(x=>x.transaction_date).sort();const [batch]=await c.query(`INSERT INTO bank_statement_batches(statement_name,source_type,gl_account_id,statement_start,statement_end,opening_balance,closing_balance,currency,imported_by) VALUES(?,?,?,?,?,?,?,'KES',?)`,[name,source,accountId,dates[0],dates[dates.length-1],money(req.body.opening_balance),money(req.body.closing_balance),req.auth.id]);
 let inserted=0,duplicates=0,autoMatched=0;
 for(const tx of rows){const hash=crypto.createHash('sha256').update([accountId,tx.transaction_date,bankNorm(tx.reference),bankNorm(tx.description),tx.debit.toFixed(2),tx.credit.toFixed(2)].join('|')).digest('hex');const [dupe]=await c.query('SELECT id FROM bank_statement_transactions WHERE transaction_hash=? LIMIT 1',[hash]);if(dupe.length){duplicates++;continue;}
  const [r]=await c.query(`INSERT INTO bank_statement_transactions(batch_id,transaction_date,description,reference,debit,credit,running_balance,transaction_hash,match_status) VALUES(?,?,?,?,?,?,?,?, 'unmatched')`,[batch.insertId,tx.transaction_date,tx.description,tx.reference||null,tx.debit,tx.credit,tx.balance,hash]);inserted++;
  const candidates=await bankMatchCandidates(c,tx,source);const exact=candidates.filter(x=>x.confidence==='high');const unique=(exact.length===1?exact:(candidates.length===1&&candidates[0].confidence==='review'?candidates:[]));
  if(unique.length===1){const m=unique[0];await c.query(`UPDATE bank_statement_transactions SET match_status='matched',matched_source_type=?,matched_source_id=?,match_method=?,matched_at=NOW() WHERE id=?`,[m.source_type,m.id,exact.length?'reference+amount+date':'unique amount+date',r.insertId]);autoMatched++;}else if(candidates.length){await c.query(`UPDATE bank_statement_transactions SET match_status='review' WHERE id=?`,[r.insertId]);}
 }
 await c.query('UPDATE bank_statement_batches SET duplicates_skipped=? WHERE id=?',[duplicates,batch.insertId]);await c.commit();res.status(201).json({message:'Statement imported. Duplicate lines were skipped; suggested matches are linked for review.',batch_id:batch.insertId,rows_read:rows.length,imported:inserted,duplicates_skipped:duplicates,auto_matched:autoMatched,review_required:inserted-autoMatched});
 }catch(e){try{await c.rollback();}catch(_){}res.status(400).json({message:'Statement import failed; no partial batch was saved.',error:e.message});}finally{c.release();}});
app.get('/api/bank-reconciliation/batches/:id',async(req,res)=>{try{
 const [[batch]]=await db.query(`SELECT b.*,a.account_name,a.account_code FROM bank_statement_batches b JOIN chart_of_accounts a ON a.id=b.gl_account_id WHERE b.id=?`,[req.params.id]);if(!batch)return res.status(404).json({message:'Statement batch not found.'});
 const [transactions]=await db.query(`SELECT * FROM bank_statement_transactions WHERE batch_id=? ORDER BY transaction_date,id`,[req.params.id]);
 for(const tx of transactions){if(tx.match_status==='review'||tx.match_status==='unmatched')tx.suggestions=await bankMatchCandidates(db,tx,batch.source_type);}
 const [[gl]]=await db.query(`SELECT COALESCE(SUM(jl.debit-jl.credit),0) balance FROM journal_lines jl JOIN journal_entries je ON je.id=jl.journal_entry_id WHERE jl.account_id=? AND je.status='posted' AND je.entry_date<=?`,[batch.gl_account_id,batch.statement_end]);
 const statementExpected=money(batch.opening_balance)+transactions.reduce((n,t)=>n+money(t.credit)-money(t.debit),0);
 res.json({batch,transactions,summary:{transaction_count:transactions.length,matched:transactions.filter(x=>x.match_status==='matched').length,unmatched:transactions.filter(x=>['unmatched','review'].includes(x.match_status)).length,duplicates:transactions.filter(x=>x.match_status==='duplicate').length,statement_calculated_closing:money(statementExpected),statement_closing:money(batch.closing_balance),statement_difference:money(batch.closing_balance)-statementExpected,gl_closing_balance:money(gl.balance),gl_difference:money(batch.closing_balance)-money(gl.balance)}});
 }catch(e){res.status(500).json({message:'Could not open statement batch.',error:process.env.NODE_ENV==='development'?e.message:undefined});}});
app.post('/api/bank-reconciliation/transactions/:id/match',async(req,res)=>{const c=await db.getConnection();try{
 const type=String(req.body.source_type||''),sourceId=Number(req.body.source_id);if(!['tenant_payment','supplier_payment','landlord_remittance'].includes(type)||!sourceId)return res.status(400).json({message:'Choose a valid Klea transaction to match.'});await c.beginTransaction();const [rows]=await c.query(`SELECT t.*,b.source_type FROM bank_statement_transactions t JOIN bank_statement_batches b ON b.id=t.batch_id WHERE t.id=? FOR UPDATE`,[req.params.id]);if(!rows.length){await c.rollback();return res.status(404).json({message:'Statement transaction not found.'});}const tx=rows[0];if(tx.match_status==='matched'){await c.rollback();return res.status(409).json({message:'This statement line is already matched.'});}
 let table,amountSql,dateSql,params;if(type==='tenant_payment'){table='payments';amountSql='amount';dateSql='payment_date';}else if(type==='supplier_payment'){table='supplier_bills';amountSql='amount';dateSql='paid_date';}else{table='landlord_remittances';amountSql='net_remittance';dateSql='paid_date';}
 const [already]=await c.query(`SELECT id FROM bank_statement_transactions WHERE matched_source_type=? AND matched_source_id=? AND match_status='matched' AND id<>? LIMIT 1`,[type,sourceId,tx.id]);if(already.length){await c.rollback();return res.status(409).json({message:'This Klea transaction is already matched to another statement line.'});}const [src]=await c.query(`SELECT id,${amountSql} amount,${dateSql} transaction_date FROM ${table} WHERE id=? ${type==='supplier_payment'?"AND status='paid'":type==='landlord_remittance'?"AND status='paid'":""} FOR UPDATE`,[sourceId]);if(!src.length){await c.rollback();return res.status(404).json({message:'Selected Klea transaction was not found or is not paid.'});}
 const expected=tx.credit>0?'tenant_payment':(type==='tenant_payment'?'tenant_payment':type);if((tx.credit>0&&type!=='tenant_payment')||(tx.debit>0&&type==='tenant_payment')){await c.rollback();return res.status(400).json({message:'Transaction direction does not match the selected record type.'});}
 if(Math.abs(money(src[0].amount)-money(tx.credit||tx.debit))>0.009){await c.rollback();return res.status(400).json({message:'Amounts do not match. Use a supported split/partial allocation workflow rather than forcing a mismatch.'});}
 await c.query(`UPDATE bank_statement_transactions SET match_status='matched',matched_source_type=?,matched_source_id=?,match_method='manual',matched_at=NOW() WHERE id=?`,[type,sourceId,tx.id]);await c.commit();res.json({message:'Statement line matched to Klea record.'});
 }catch(e){try{await c.rollback();}catch(_){}res.status(500).json({message:'Could not match statement line.',error:process.env.NODE_ENV==='development'?e.message:undefined});}finally{c.release();}});
app.post('/api/bank-reconciliation/transactions/:id/ignore',async(req,res)=>{try{const [r]=await db.query(`UPDATE bank_statement_transactions SET match_status='ignored',review_note=? WHERE id=? AND match_status<>'matched'`,[String(req.body.reason||'Reviewed; no CRM transaction expected.').slice(0,500),req.params.id]);if(!r.affectedRows)return res.status(409).json({message:'Line is already matched or was not found.'});res.json({message:'Statement line marked as reviewed/ignored.'});}catch(e){res.status(500).json({message:'Could not update statement line.'});}});
app.post('/api/bank-reconciliation/batches/:id/adjust',async(req,res)=>{const c=await db.getConnection();try{
 const amount=money(req.body.amount),counter=String(req.body.counter_account_code||''),direction=String(req.body.direction||'');if(!(amount>0)||!['debit','credit'].includes(direction)||!counter)return res.status(400).json({message:'Enter a positive adjustment amount, direction and counterpart account.'});await c.beginTransaction();const [rows]=await c.query(`SELECT * FROM bank_statement_batches WHERE id=? FOR UPDATE`,[req.params.id]);if(!rows.length){await c.rollback();return res.status(404).json({message:'Batch not found.'});}const b=rows[0];const date=kleaDate(req.body.entry_date)||b.statement_end;const cashCode=(await c.query('SELECT account_code FROM chart_of_accounts WHERE id=?',[b.gl_account_id]))[0][0].account_code;const debit=direction==='debit'?cashCode:counter,credit=direction==='debit'?counter:cashCode;
 await insertJournal(c,{entryDate:date,description:`Bank reconciliation adjustment — ${b.statement_name}: ${String(req.body.reason||'').slice(0,300)}`,sourceType:'bank_recon_adjustment',sourceId:Number(b.id),debitCode:debit,creditCode:credit,amount,createdBy:req.auth.id});await c.query(`INSERT INTO bank_reconciliation_adjustments(batch_id,amount,direction,counter_account_code,reason,created_by) VALUES(?,?,?,?,?,?)`,[b.id,amount,direction,counter,String(req.body.reason||'').slice(0,500),req.auth.id]);await c.commit();res.json({message:'Adjustment journal posted. Refresh the reconciliation to review the updated GL balance.'});
 }catch(e){try{await c.rollback();}catch(_){}res.status(500).json({message:'Could not post reconciliation adjustment.',error:process.env.NODE_ENV==='development'?e.message:undefined});}finally{c.release();}});
app.post('/api/bank-reconciliation/batches/:id/complete',async(req,res)=>{const c=await db.getConnection();try{await c.beginTransaction();const [rows]=await c.query(`SELECT * FROM bank_statement_batches WHERE id=? FOR UPDATE`,[req.params.id]);if(!rows.length){await c.rollback();return res.status(404).json({message:'Batch not found.'});}const b=rows[0];const [unmatched]=await c.query(`SELECT COUNT(*) n FROM bank_statement_transactions WHERE batch_id=? AND match_status IN ('unmatched','review')`,[b.id]);const [[gl]]=await c.query(`SELECT COALESCE(SUM(jl.debit-jl.credit),0) balance FROM journal_lines jl JOIN journal_entries je ON je.id=jl.journal_entry_id WHERE jl.account_id=? AND je.status='posted' AND je.entry_date<=?`,[b.gl_account_id,b.statement_end]);const diff=Math.round((money(b.closing_balance)-money(gl.balance))*100)/100;if(Number(unmatched.n)>0){await c.rollback();return res.status(409).json({message:`${unmatched.n} statement line(s) remain unmatched or under review. Match or mark them reviewed before completing.`});}if(Math.abs(diff)>0.009){await c.rollback();return res.status(409).json({message:`Statement and General Ledger differ by KES ${diff.toFixed(2)}. Review the difference or post an authorised adjustment first.`,difference:diff,gl_balance:money(gl.balance)});}await c.query(`UPDATE bank_statement_batches SET status='reconciled',reconciled_by=?,reconciled_at=NOW(),gl_closing_balance=? WHERE id=?`,[req.auth.id,money(gl.balance),b.id]);await c.commit();res.json({message:'Statement reconciled. All lines reviewed and the closing balance agrees with the General Ledger.'});}catch(e){try{await c.rollback();}catch(_){}res.status(500).json({message:'Could not complete reconciliation.',error:process.env.NODE_ENV==='development'?e.message:undefined});}finally{c.release();}});


// ============================================================
// KLEA TAX FOUNDATION — taxpayer identity, property issuer choice,
// tax invoice snapshots and eTIMS readiness (no unapproved live API calls).
// ============================================================
app.get('/api/tax/setup', async (req,res)=>{
 try {
  const [profiles]=await db.query(`SELECT tp.*,l.name AS landlord_name FROM tax_taxpayer_profiles tp LEFT JOIN landlords l ON l.id=tp.landlord_id ORDER BY tp.owner_type,tp.id`);
  const [properties]=await db.query(`SELECT p.id,p.name,p.location,p.landlord_id,l.name AS landlord_name,pts.invoice_issuer,pts.taxpayer_profile_id,pts.property_use,pts.rental_tax_regime,pts.vat_treatment,pts.vat_rate,pts.effective_from,pts.effective_to,tp.legal_name AS issuer_name,tp.kra_pin AS issuer_pin FROM properties p LEFT JOIN landlords l ON l.id=p.landlord_id LEFT JOIN tax_property_settings pts ON pts.property_id=p.id AND pts.is_current=1 LEFT JOIN tax_taxpayer_profiles tp ON tp.id=pts.taxpayer_profile_id WHERE COALESCE(p.is_deleted,0)=0 ORDER BY p.name`);
  const [invoices]=await db.query(`SELECT ti.*,p.name AS property_name,tp.legal_name AS taxpayer_name,tp.kra_pin FROM tax_invoices ti LEFT JOIN properties p ON p.id=ti.property_id LEFT JOIN tax_taxpayer_profiles tp ON tp.id=ti.taxpayer_profile_id ORDER BY ti.id DESC LIMIT 100`);
  res.json({profiles,properties,invoices,etims:{enabled:false,mode:'sandbox_workflow_available',message:'Sandbox OSCU workflow is available separately. Production submission remains locked pending KRA certification and production approval.'}});
 } catch(e){res.status(500).json({message:'Could not load tax setup',error:e.message});}
});
app.post('/api/tax/profiles', async(req,res)=>{
 try {
  const owner=String(req.body.owner_type||'').toUpperCase(),landlordId=owner==='LANDLORD'?Number(req.body.landlord_id):null;
  const legal=String(req.body.legal_name||'').trim(),pin=String(req.body.kra_pin||'').trim().toUpperCase();
  if(!['KLEA','LANDLORD'].includes(owner)||!legal||!pin)return res.status(400).json({message:'Choose Klea or landlord, and enter legal taxpayer name and KRA PIN.'});
  if(owner==='LANDLORD'){if(!Number.isInteger(landlordId)||landlordId<1)return res.status(400).json({message:'Select the landlord linked to this taxpayer profile.'});const [l]=await db.query('SELECT id FROM landlords WHERE id=?',[landlordId]);if(!l.length)return res.status(404).json({message:'Landlord not found.'});}
  const [r]=await db.query(`INSERT INTO tax_taxpayer_profiles(owner_type,landlord_id,legal_name,kra_pin,residency_status,taxpayer_type,vat_registered,vat_pin,tax_regime,etims_status) VALUES(?,?,?,?,?,?,?,?,?,'not_configured')`,[owner,landlordId,legal,pin,String(req.body.residency_status||'resident'),String(req.body.taxpayer_type||'individual'),req.body.vat_registered?1:0,String(req.body.vat_pin||'').trim()||null,String(req.body.tax_regime||'unclassified')]);
  res.status(201).json({message:'Taxpayer profile created.',id:r.insertId});
 }catch(e){res.status(e.code==='ER_DUP_ENTRY'?409:500).json({message:'Could not create taxpayer profile',error:e.message});}
});
app.put('/api/tax/properties/:id', async(req,res)=>{
 const c=await db.getConnection();try{
  const id=Number(req.params.id),issuer=String(req.body.invoice_issuer||'').toUpperCase(),profileId=Number(req.body.taxpayer_profile_id),use=String(req.body.property_use||'').toLowerCase();
  if(!['KLEA','LANDLORD'].includes(issuer)||!['residential','commercial','mixed'].includes(use))return res.status(400).json({message:'Select a valid invoice issuer and property use.'});
  const [p]=await c.query('SELECT id,landlord_id FROM properties WHERE id=? AND COALESCE(is_deleted,0)=0',[id]);if(!p.length)return res.status(404).json({message:'Property not found.'});
  const [tp]=await c.query('SELECT * FROM tax_taxpayer_profiles WHERE id=? AND owner_type=? AND ((? IS NULL AND landlord_id IS NULL) OR landlord_id=?)',[profileId,issuer,issuer==='KLEA'?null:p[0].landlord_id,p[0].landlord_id]);
  if(!tp.length)return res.status(400).json({message:'The selected taxpayer profile does not belong to the chosen invoice issuer for this property.'});
  const from=String(req.body.effective_from||new Date().toISOString().slice(0,10)),to=req.body.effective_to||null,vatRate=Math.max(0,Math.min(100,Number(req.body.vat_rate||0)));
  await c.beginTransaction();await c.query('UPDATE tax_property_settings SET is_current=0,effective_to=COALESCE(effective_to,DATE_SUB(?,INTERVAL 1 DAY)) WHERE property_id=? AND is_current=1',[from,id]);
  await c.query(`INSERT INTO tax_property_settings(property_id,invoice_issuer,taxpayer_profile_id,property_use,rental_tax_regime,vat_treatment,vat_rate,effective_from,effective_to,is_current) VALUES(?,?,?,?,?,?,?,?,?,?)`,[id,issuer,profileId,use,String(req.body.rental_tax_regime||'unclassified'),String(req.body.vat_treatment||'not_assessed'),vatRate,from,to,to?0:1]);
  await c.commit();res.json({message:'Property tax configuration saved with an effective-dated taxpayer assignment.'});
 }catch(e){try{await c.rollback()}catch(_){}res.status(500).json({message:'Could not save property tax settings',error:e.message});}finally{c.release();}
});
app.post('/api/tax/invoices/from-crm/:invoiceId', async(req,res)=>{
 const c=await db.getConnection();try{
  const invoiceId=Number(req.params.invoiceId);await c.beginTransaction();
  const [inv]=await c.query(`SELECT i.*,u.property_id FROM invoices i LEFT JOIN tenants t ON t.id=i.tenant_id LEFT JOIN units u ON u.id=t.unit_id WHERE i.id=? AND COALESCE(i.is_deleted,0)=0 FOR UPDATE`,[invoiceId]);
  if(!inv.length){await c.rollback();return res.status(404).json({message:'CRM invoice not found.'});}
  const [cfg]=await c.query(`SELECT pts.*,tp.legal_name,tp.kra_pin,tp.vat_registered,tp.vat_pin FROM tax_property_settings pts JOIN tax_taxpayer_profiles tp ON tp.id=pts.taxpayer_profile_id WHERE pts.property_id=? AND pts.is_current=1 AND pts.effective_from<=CURDATE() AND (pts.effective_to IS NULL OR pts.effective_to>=CURDATE()) ORDER BY pts.id DESC LIMIT 1`,[inv[0].property_id]);
  if(!cfg.length){await c.rollback();return res.status(409).json({message:'Configure the property tax issuer and taxpayer profile before creating a tax invoice.'});}
  const [prior]=await c.query('SELECT id FROM tax_invoices WHERE crm_invoice_id=?',[invoiceId]);if(prior.length){await c.rollback();return res.status(409).json({message:'A tax invoice record already exists for this CRM invoice.',tax_invoice_id:prior[0].id});}
  const base=Math.round(Number(inv[0].amount||0)*100)/100,rate=cfg[0].vat_treatment==='standard_rated'?Number(cfg[0].vat_rate):0,vat=Math.round(base*rate)/100,total=Math.round((base+vat)*100)/100;
  const [r]=await c.query(`INSERT INTO tax_invoices(crm_invoice_id,property_id,taxpayer_profile_id,invoice_issuer,taxpayer_legal_name_snapshot,taxpayer_pin_snapshot,property_use_snapshot,rental_tax_regime_snapshot,vat_treatment_snapshot,vat_rate,taxable_amount,vat_amount,total_amount,currency,etims_status,created_by) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?, 'not_submitted',?)`,[invoiceId,inv[0].property_id,cfg[0].taxpayer_profile_id,cfg[0].invoice_issuer,cfg[0].legal_name,cfg[0].kra_pin,cfg[0].property_use,cfg[0].rental_tax_regime,cfg[0].vat_treatment,rate,base,vat,total,inv[0].currency||'KES',req.auth.id]);
  await c.query(`INSERT INTO tax_audit_log(tax_invoice_id,action,actor_user_id,details_json) VALUES(?,'created_from_crm_invoice',?,?)`,[r.insertId,req.auth.id,JSON.stringify({crm_invoice_id:invoiceId,issuer:cfg[0].invoice_issuer,taxpayer_profile_id:cfg[0].taxpayer_profile_id})]);
  await c.commit();res.status(201).json({message:'Tax invoice record created. It has not been submitted to KRA eTIMS.',tax_invoice_id:r.insertId,taxable_amount:base,vat_amount:vat,total_amount:total,etims_status:'not_submitted'});
 }catch(e){try{await c.rollback()}catch(_){}res.status(500).json({message:'Could not create tax invoice record',error:e.message});}finally{c.release();}
});

// ============================================================
// TAX CALCULATION & COMPLIANCE ENGINE
// Taxpayer-scoped transactions, VAT journals, WHT certificates,
// credit notes and monthly filing workpapers. KRA filing remains manual.
// ============================================================
function taxRound(n){return Math.round((Number(n||0)+Number.EPSILON)*100)/100;}
function taxPeriodDue(type,y,m){const d=new Date(Date.UTC(y,m,20));return d.toISOString().slice(0,10);}
app.get('/api/tax/compliance/setup',async(req,res)=>{try{
 const [profiles]=await db.query(`SELECT id,owner_type,landlord_id,legal_name,kra_pin,residency_status,taxpayer_type,vat_registered,tax_regime FROM tax_taxpayer_profiles WHERE is_active=1 ORDER BY owner_type,legal_name`);
 const [recent]=await db.query(`SELECT t.*,p.name property_name,tp.legal_name taxpayer_name,tp.kra_pin FROM tax_compliance_transactions t JOIN tax_taxpayer_profiles tp ON tp.id=t.taxpayer_profile_id LEFT JOIN properties p ON p.id=t.property_id ORDER BY t.transaction_date DESC,t.id DESC LIMIT 150`);
 const [credits]=await db.query(`SELECT cn.*,ti.taxpayer_legal_name_snapshot taxpayer_name,ti.taxpayer_pin_snapshot taxpayer_pin,ti.crm_invoice_id FROM tax_credit_notes cn JOIN tax_invoices ti ON ti.id=cn.original_tax_invoice_id ORDER BY cn.id DESC LIMIT 100`);
 const [filings]=await db.query(`SELECT f.*,tp.legal_name taxpayer_name,tp.kra_pin FROM tax_period_filings f JOIN tax_taxpayer_profiles tp ON tp.id=f.taxpayer_profile_id ORDER BY f.period_year DESC,f.period_month DESC,f.id DESC LIMIT 100`);
 res.json({profiles,transactions:recent,credit_notes:credits,filings});
 }catch(e){res.status(500).json({message:'Could not load tax compliance workspace. Apply the tax compliance migration first.',error:e.message});}});
app.post('/api/tax/compliance/transactions',async(req,res)=>{const c=await db.getConnection();try{
 const profileId=Number(req.body.taxpayer_profile_id),propertyId=req.body.property_id?Number(req.body.property_id):null,type=String(req.body.tax_type||'').toUpperCase(),date=String(req.body.transaction_date||new Date().toISOString().slice(0,10)),base=taxRound(req.body.taxable_base),rate=Number(req.body.rate_percent),notes=String(req.body.notes||'').slice(0,500);
 if(!profileId||!/^\d{4}-\d{2}-\d{2}$/.test(date)||!(base>0)||!Number.isFinite(rate)||rate<0||rate>100||!['MRI','WHT_RENT','VAT_OUTPUT','VAT_INPUT','OTHER'].includes(type))return res.status(400).json({message:'Enter a taxpayer, valid date, positive taxable amount, valid rate and supported tax type.'});
 await c.beginTransaction();const [pr]=await c.query('SELECT * FROM tax_taxpayer_profiles WHERE id=? AND is_active=1 FOR UPDATE',[profileId]);if(!pr.length){await c.rollback();return res.status(404).json({message:'Active taxpayer profile not found.'});}
 let prop=null;if(propertyId){const [pp]=await c.query(`SELECT pts.*,p.landlord_id,tp.residency_status FROM tax_property_settings pts JOIN properties p ON p.id=pts.property_id JOIN tax_taxpayer_profiles tp ON tp.id=pts.taxpayer_profile_id WHERE pts.property_id=? AND pts.is_current=1 AND pts.taxpayer_profile_id=? AND pts.effective_from<=? AND (pts.effective_to IS NULL OR pts.effective_to>=?)`,[propertyId,profileId,date,date]);if(!pp.length){await c.rollback();return res.status(400).json({message:'Property does not have an effective tax configuration for this taxpayer and date.'});}prop=pp[0];}
 if(type==='MRI'){
  if(pr[0].residency_status!=='resident'||!prop||prop.property_use!=='residential'||String(prop.rental_tax_regime).toUpperCase()!=='MRI'){await c.rollback();return res.status(400).json({message:'MRI requires a resident taxpayer and a residential property explicitly configured for MRI. Commercial and non-resident cases are excluded.'});}
  const y=Number(date.slice(0,4));const [annual]=await c.query(`SELECT COALESCE(SUM(taxable_base),0) total FROM tax_compliance_transactions WHERE taxpayer_profile_id=? AND tax_type='MRI' AND period_year=? AND status IN ('posted','paid')`,[profileId,y]);const annualGross=taxRound(Number(annual[0].total)+base);if(annualGross<288000||annualGross>15000000){await c.rollback();return res.status(400).json({message:`MRI eligibility check: annual gross rent including this transaction is KSh ${annualGross.toFixed(2)}. The configured MRI range is above KSh 288,000 and up to KSh 15,000,000; verify eligibility and any election before posting.`});}
  if(Math.abs(rate-7.5)>0.0001){await c.rollback();return res.status(400).json({message:'For an eligible MRI transaction, use the current 7.5% rate or review the applicable law before changing the rate.'});}
 }
 if(type==='VAT_OUTPUT'&&(!pr[0].vat_registered||!prop||prop.vat_treatment!=='standard_rated')){await c.rollback();return res.status(400).json({message:'Output VAT requires a VAT-registered taxpayer and a property configured as standard-rated.'});}
 if(type==='VAT_INPUT'&&!pr[0].vat_registered){await c.rollback();return res.status(400).json({message:'Input VAT can only be recorded against a VAT-registered taxpayer profile.'});}
 const tax=taxRound(base*rate/100),y=Number(date.slice(0,4)),m=Number(date.slice(5,7));
 const [r]=await c.query(`INSERT INTO tax_compliance_transactions(taxpayer_profile_id,property_id,tax_type,transaction_date,period_year,period_month,taxable_base,rate_percent,tax_amount,status,notes,created_by) VALUES(?,?,?,?,?,?,?, ?,?,'posted',?,?)`,[profileId,propertyId,type,date,y,m,base,rate,tax,notes,req.auth.id]);
 let journal=null;
 if(type==='VAT_OUTPUT'&&tax>0){journal=await insertJournal(c,{entryDate:date,description:`Output VAT reclassification — tax transaction #${r.insertId}`,sourceType:'tax_vat_output',sourceId:r.insertId,debitCode:'4000',creditCode:'2300',amount:tax,propertyId,createdBy:req.auth.id});}
 if(type==='VAT_INPUT'&&tax>0){journal=await insertJournal(c,{entryDate:date,description:`Input VAT recovery — tax transaction #${r.insertId}`,sourceType:'tax_vat_input',sourceId:r.insertId,debitCode:'1300',creditCode:'5000',amount:tax,propertyId,createdBy:req.auth.id});}
 if(journal)await c.query('UPDATE tax_compliance_transactions SET accounting_journal_id=? WHERE id=?',[journal,r.insertId]);
 await c.query(`INSERT INTO tax_audit_log(action,actor_user_id,details_json) VALUES(?,?,?)`,['compliance_transaction_created',req.auth.id,JSON.stringify({transaction_id:r.insertId,taxpayer_profile_id:profileId,tax_type:type,base,rate,tax,journal})]);
 await c.commit();res.status(201).json({message:'Tax transaction recorded.',id:r.insertId,taxable_base:base,rate_percent:rate,tax_amount:tax,accounting_journal_id:journal});
 }catch(e){try{await c.rollback()}catch(_){}res.status(500).json({message:'Could not record tax transaction',error:e.message});}finally{c.release();}});
app.post('/api/tax/compliance/withholding',async(req,res)=>{const c=await db.getConnection();try{
 const profileId=Number(req.body.taxpayer_profile_id),propertyId=Number(req.body.property_id),base=taxRound(req.body.taxable_base),date=String(req.body.transaction_date||new Date().toISOString().slice(0,10)),agent=String(req.body.withholding_agent_name||'').trim(),agentPin=String(req.body.withholding_agent_pin||'').trim()||null,certificate=String(req.body.certificate_number||'').trim()||null;
 if(!profileId||!propertyId||!(base>0)||!agent||!/^\d{4}-\d{2}-\d{2}$/.test(date))return res.status(400).json({message:'Taxpayer, property, date, rent amount and withholding agent name are required.'});
 await c.beginTransaction();const [p]=await c.query(`SELECT tp.*,pts.property_use,pts.rental_tax_regime FROM tax_taxpayer_profiles tp JOIN tax_property_settings pts ON pts.taxpayer_profile_id=tp.id AND pts.property_id=? AND pts.is_current=1 WHERE tp.id=? AND tp.is_active=1`,[propertyId,profileId]);if(!p.length){await c.rollback();return res.status(400).json({message:'The property is not configured under this taxpayer.'});}
 const nonresident=p[0].residency_status==='non_resident';let rate=nonresident?30:(p[0].property_use==='commercial'?10:(String(p[0].rental_tax_regime).toUpperCase()==='MRI'?7.5:10));
 const tax=taxRound(base*rate/100),y=Number(date.slice(0,4)),m=Number(date.slice(5,7));const [r]=await c.query(`INSERT INTO tax_compliance_transactions(taxpayer_profile_id,property_id,tax_type,transaction_date,period_year,period_month,counterparty_name,counterparty_pin,taxable_base,rate_percent,tax_amount,status,notes,created_by) VALUES(?,?, 'WHT_RENT',?,?,?,?,?,?,?,?,'posted',?,?)`,[profileId,propertyId,date.slice(0,10),y,m,agent,agentPin,base,rate,tax,'Rent withholding record; confirm withholding-agent appointment and current applicable rate.',req.auth.id]);
 await c.query(`INSERT INTO tax_withholding_certificates(compliance_transaction_id,certificate_number,withholding_agent_name,withholding_agent_pin,certificate_date) VALUES(?,?,?,?,?)`,[r.insertId,certificate,agent,agentPin,date]);
 await c.query(`INSERT INTO tax_audit_log(action,actor_user_id,details_json) VALUES('rent_withholding_recorded',?,?)`,[req.auth.id,JSON.stringify({transaction_id:r.insertId,taxpayer_profile_id:profileId,property_id:propertyId,rate,tax})]);await c.commit();res.status(201).json({message:'Rent withholding recorded. Verify agent appointment and obtain the official KRA certificate/remittance evidence.',id:r.insertId,rate_percent:rate,tax_amount:tax});
 }catch(e){try{await c.rollback()}catch(_){}res.status(500).json({message:'Could not record withholding tax',error:e.message});}finally{c.release();}});
app.post('/api/tax/credit-notes',async(req,res)=>{const c=await db.getConnection();try{
 const invoiceId=Number(req.body.tax_invoice_id),number=String(req.body.credit_note_number||'').trim(),date=String(req.body.credit_date||new Date().toISOString().slice(0,10)),reason=String(req.body.reason||'').trim(),base=taxRound(req.body.taxable_amount),vat=taxRound(req.body.vat_amount);
 if(!invoiceId||!number||!reason||!(base>0)||!/^\d{4}-\d{2}-\d{2}$/.test(date))return res.status(400).json({message:'Original tax invoice, unique credit note number, date, reason and positive credit amount are required.'});
 await c.beginTransaction();const [inv]=await c.query('SELECT * FROM tax_invoices WHERE id=? FOR UPDATE',[invoiceId]);if(!inv.length){await c.rollback();return res.status(404).json({message:'Original tax invoice not found.'});}
 const [prior]=await c.query(`SELECT COALESCE(SUM(taxable_amount),0) base,COALESCE(SUM(vat_amount),0) vat FROM tax_credit_notes WHERE original_tax_invoice_id=?`,[invoiceId]);if(base>Number(inv[0].taxable_amount)-Number(prior[0].base)+0.001||vat>Number(inv[0].vat_amount)-Number(prior[0].vat)+0.001){await c.rollback();return res.status(400).json({message:'Credit note exceeds the remaining uncredited taxable or VAT amount.'});}
 const total=taxRound(base+vat);const [r]=await c.query(`INSERT INTO tax_credit_notes(original_tax_invoice_id,credit_note_number,credit_date,reason,taxable_amount,vat_amount,total_amount,created_by) VALUES(?,?,?,?,?,?,?,?)`,[invoiceId,number,date,reason,base,vat,total,req.auth.id]);
 if(base>0)await insertJournal(c,{entryDate:date,description:`Revenue reversal for credit note ${number}`,sourceType:'tax_credit_base',sourceId:r.insertId,debitCode:'4000',creditCode:'1100',amount:base,propertyId:inv[0].property_id,createdBy:req.auth.id});if(vat>0)await insertJournal(c,{entryDate:date,description:`VAT reversal for credit note ${number}`,sourceType:'tax_credit_vat',sourceId:r.insertId,debitCode:'2300',creditCode:'1100',amount:vat,propertyId:inv[0].property_id,createdBy:req.auth.id});
 await c.query(`INSERT INTO tax_audit_log(tax_invoice_id,action,actor_user_id,details_json) VALUES(?,'credit_note_created',?,?)`,[invoiceId,req.auth.id,JSON.stringify({credit_note_id:r.insertId,number,base,vat,total,issuer:inv[0].invoice_issuer,pin:inv[0].taxpayer_pin_snapshot})]);await c.commit();res.status(201).json({message:'Credit note recorded against the original taxpayer and invoice. Submit through the same eTIMS solution that issued the original when certified.',id:r.insertId,total_amount:total});
 }catch(e){try{await c.rollback()}catch(_){}res.status(500).json({message:'Could not create credit note',error:e.code==='ER_DUP_ENTRY'?'Credit note number already exists.':e.message});}finally{c.release();}});
app.get('/api/tax/compliance/report',async(req,res)=>{try{
 const profileId=Number(req.query.taxpayer_profile_id),year=Number(req.query.year),month=Number(req.query.month);if(!profileId||!year||month<1||month>12)return res.status(400).json({message:'Choose taxpayer, year and month.'});
 const [p]=await db.query('SELECT id,legal_name,kra_pin,residency_status,tax_regime,vat_registered FROM tax_taxpayer_profiles WHERE id=?',[profileId]);if(!p.length)return res.status(404).json({message:'Taxpayer not found.'});
 const [rows]=await db.query(`SELECT tax_type,COUNT(*) transaction_count,SUM(taxable_base) taxable_base,SUM(tax_amount) tax_amount FROM tax_compliance_transactions WHERE taxpayer_profile_id=? AND period_year=? AND period_month=? AND status IN ('posted','paid') GROUP BY tax_type ORDER BY tax_type`,[profileId,year,month]);
 const [credits]=await db.query(`SELECT COALESCE(SUM(cn.taxable_amount),0) credit_base,COALESCE(SUM(cn.vat_amount),0) credit_vat FROM tax_credit_notes cn JOIN tax_invoices ti ON ti.id=cn.original_tax_invoice_id WHERE ti.taxpayer_profile_id=? AND YEAR(cn.credit_date)=? AND MONTH(cn.credit_date)=?`,[profileId,year,month]);
 const [filing]=await db.query('SELECT * FROM tax_period_filings WHERE taxpayer_profile_id=? AND period_year=? AND period_month=? ORDER BY id DESC LIMIT 1',[profileId,year,month]);res.json({taxpayer:p[0],year,month,transactions:rows,credit_notes:credits[0],filing:filing[0]||null,due_dates:{MRI:taxPeriodDue('MRI',year,month),VAT:taxPeriodDue('VAT',year,month),WHT:'Within five working days after deduction where applicable; verify the relevant withholding obligation.'},disclaimer:'Workpaper only. Confirm filing obligation, credits, rates and due dates against current KRA rules before filing.'});
 }catch(e){res.status(500).json({message:'Could not generate tax period report',error:e.message});}});
app.post('/api/tax/compliance/filings',async(req,res)=>{try{
 const profileId=Number(req.body.taxpayer_profile_id),type=String(req.body.tax_type||'').toUpperCase(),year=Number(req.body.period_year),month=Number(req.body.period_month),status=String(req.body.status||'prepared');if(!profileId||!['MRI','WHT_RENT','VAT','OTHER'].includes(type)||!year||month<1||month>12||!['open','prepared','filed','paid','amended'].includes(status))return res.status(400).json({message:'Invalid filing period details.'});
 const [sum]=await db.query(`SELECT COALESCE(SUM(taxable_base),0) base,COALESCE(SUM(tax_amount),0) tax FROM tax_compliance_transactions WHERE taxpayer_profile_id=? AND period_year=? AND period_month=? AND status IN ('posted','paid') AND ((?='VAT' AND tax_type IN ('VAT_OUTPUT','VAT_INPUT')) OR (?='MRI' AND tax_type='MRI') OR (?='WHT_RENT' AND tax_type='WHT_RENT') OR (?='OTHER' AND tax_type='OTHER'))`,[profileId,year,month,type,type,type,type]);
 const assessed=type==='VAT'?taxRound(Number(sum[0].tax)):taxRound(Number(sum[0].tax));const due=taxPeriodDue(type,year,month);
 await db.query(`INSERT INTO tax_period_filings(taxpayer_profile_id,tax_type,period_year,period_month,taxable_base,tax_assessed,tax_balance,filing_due_date,status,created_by) VALUES(?,?,?,?,?,?,?,?,?,?) ON DUPLICATE KEY UPDATE taxable_base=VALUES(taxable_base),tax_assessed=VALUES(tax_assessed),tax_balance=VALUES(tax_balance),filing_due_date=VALUES(filing_due_date),status=VALUES(status)`,[profileId,type,year,month,taxRound(sum[0].base),assessed,assessed,due,status,req.auth.id]);res.json({message:'Filing workpaper saved.',taxable_base:taxRound(sum[0].base),tax_assessed:assessed,due_date:due});
 }catch(e){res.status(500).json({message:'Could not save filing workpaper',error:e.message});}});

// ============================================================
// TAX CALCULATION & COMPLIANCE ENGINE
// Taxpayer-scoped transactions, VAT journals, WHT certificates,
// credit notes and monthly filing workpapers. KRA filing remains manual.
// ============================================================
function taxRound(n){return Math.round((Number(n||0)+Number.EPSILON)*100)/100;}
function taxPeriodDue(type,y,m){const d=new Date(Date.UTC(y,m,20));return d.toISOString().slice(0,10);}
app.get('/api/tax/compliance/setup',async(req,res)=>{try{
 const [profiles]=await db.query(`SELECT id,owner_type,landlord_id,legal_name,kra_pin,residency_status,taxpayer_type,vat_registered,tax_regime FROM tax_taxpayer_profiles WHERE is_active=1 ORDER BY owner_type,legal_name`);
 const [recent]=await db.query(`SELECT t.*,p.name property_name,tp.legal_name taxpayer_name,tp.kra_pin FROM tax_compliance_transactions t JOIN tax_taxpayer_profiles tp ON tp.id=t.taxpayer_profile_id LEFT JOIN properties p ON p.id=t.property_id ORDER BY t.transaction_date DESC,t.id DESC LIMIT 150`);
 const [credits]=await db.query(`SELECT cn.*,ti.taxpayer_legal_name_snapshot taxpayer_name,ti.taxpayer_pin_snapshot taxpayer_pin,ti.crm_invoice_id FROM tax_credit_notes cn JOIN tax_invoices ti ON ti.id=cn.original_tax_invoice_id ORDER BY cn.id DESC LIMIT 100`);
 const [filings]=await db.query(`SELECT f.*,tp.legal_name taxpayer_name,tp.kra_pin FROM tax_period_filings f JOIN tax_taxpayer_profiles tp ON tp.id=f.taxpayer_profile_id ORDER BY f.period_year DESC,f.period_month DESC,f.id DESC LIMIT 100`);
 res.json({profiles,transactions:recent,credit_notes:credits,filings});
 }catch(e){res.status(500).json({message:'Could not load tax compliance workspace. Apply the tax compliance migration first.',error:e.message});}});
app.post('/api/tax/compliance/transactions',async(req,res)=>{const c=await db.getConnection();try{
 const profileId=Number(req.body.taxpayer_profile_id),propertyId=req.body.property_id?Number(req.body.property_id):null,type=String(req.body.tax_type||'').toUpperCase(),date=String(req.body.transaction_date||new Date().toISOString().slice(0,10)),base=taxRound(req.body.taxable_base),rate=Number(req.body.rate_percent),notes=String(req.body.notes||'').slice(0,500);
 if(!profileId||!/^\d{4}-\d{2}-\d{2}$/.test(date)||!(base>0)||!Number.isFinite(rate)||rate<0||rate>100||!['MRI','WHT_RENT','VAT_OUTPUT','VAT_INPUT','OTHER'].includes(type))return res.status(400).json({message:'Enter a taxpayer, valid date, positive taxable amount, valid rate and supported tax type.'});
 await c.beginTransaction();const [pr]=await c.query('SELECT * FROM tax_taxpayer_profiles WHERE id=? AND is_active=1 FOR UPDATE',[profileId]);if(!pr.length){await c.rollback();return res.status(404).json({message:'Active taxpayer profile not found.'});}
 let prop=null;if(propertyId){const [pp]=await c.query(`SELECT pts.*,p.landlord_id,tp.residency_status FROM tax_property_settings pts JOIN properties p ON p.id=pts.property_id JOIN tax_taxpayer_profiles tp ON tp.id=pts.taxpayer_profile_id WHERE pts.property_id=? AND pts.is_current=1 AND pts.taxpayer_profile_id=? AND pts.effective_from<=? AND (pts.effective_to IS NULL OR pts.effective_to>=?)`,[propertyId,profileId,date,date]);if(!pp.length){await c.rollback();return res.status(400).json({message:'Property does not have an effective tax configuration for this taxpayer and date.'});}prop=pp[0];}
 if(type==='MRI'){
  if(pr[0].residency_status!=='resident'||!prop||prop.property_use!=='residential'||String(prop.rental_tax_regime).toUpperCase()!=='MRI'){await c.rollback();return res.status(400).json({message:'MRI requires a resident taxpayer and a residential property explicitly configured for MRI. Commercial and non-resident cases are excluded.'});}
  const y=Number(date.slice(0,4));const [annual]=await c.query(`SELECT COALESCE(SUM(taxable_base),0) total FROM tax_compliance_transactions WHERE taxpayer_profile_id=? AND tax_type='MRI' AND period_year=? AND status IN ('posted','paid')`,[profileId,y]);const annualGross=taxRound(Number(annual[0].total)+base);if(annualGross<288000||annualGross>15000000){await c.rollback();return res.status(400).json({message:`MRI eligibility check: annual gross rent including this transaction is KSh ${annualGross.toFixed(2)}. The configured MRI range is above KSh 288,000 and up to KSh 15,000,000; verify eligibility and any election before posting.`});}
  if(Math.abs(rate-7.5)>0.0001){await c.rollback();return res.status(400).json({message:'For an eligible MRI transaction, use the current 7.5% rate or review the applicable law before changing the rate.'});}
 }
 if(type==='VAT_OUTPUT'&&(!pr[0].vat_registered||!prop||prop.vat_treatment!=='standard_rated')){await c.rollback();return res.status(400).json({message:'Output VAT requires a VAT-registered taxpayer and a property configured as standard-rated.'});}
 if(type==='VAT_INPUT'&&!pr[0].vat_registered){await c.rollback();return res.status(400).json({message:'Input VAT can only be recorded against a VAT-registered taxpayer profile.'});}
 const tax=taxRound(base*rate/100),y=Number(date.slice(0,4)),m=Number(date.slice(5,7));
 const [r]=await c.query(`INSERT INTO tax_compliance_transactions(taxpayer_profile_id,property_id,tax_type,transaction_date,period_year,period_month,taxable_base,rate_percent,tax_amount,status,notes,created_by) VALUES(?,?,?,?,?,?,?, ?,?,'posted',?,?)`,[profileId,propertyId,type,date,y,m,base,rate,tax,notes,req.auth.id]);
 let journal=null;
 if(type==='VAT_OUTPUT'&&tax>0){journal=await insertJournal(c,{entryDate:date,description:`Output VAT reclassification — tax transaction #${r.insertId}`,sourceType:'tax_vat_output',sourceId:r.insertId,debitCode:'4000',creditCode:'2300',amount:tax,propertyId,createdBy:req.auth.id});}
 if(type==='VAT_INPUT'&&tax>0){journal=await insertJournal(c,{entryDate:date,description:`Input VAT recovery — tax transaction #${r.insertId}`,sourceType:'tax_vat_input',sourceId:r.insertId,debitCode:'1300',creditCode:'5000',amount:tax,propertyId,createdBy:req.auth.id});}
 if(journal)await c.query('UPDATE tax_compliance_transactions SET accounting_journal_id=? WHERE id=?',[journal,r.insertId]);
 await c.query(`INSERT INTO tax_audit_log(action,actor_user_id,details_json) VALUES(?,?,?)`,['compliance_transaction_created',req.auth.id,JSON.stringify({transaction_id:r.insertId,taxpayer_profile_id:profileId,tax_type:type,base,rate,tax,journal})]);
 await c.commit();res.status(201).json({message:'Tax transaction recorded.',id:r.insertId,taxable_base:base,rate_percent:rate,tax_amount:tax,accounting_journal_id:journal});
 }catch(e){try{await c.rollback()}catch(_){}res.status(500).json({message:'Could not record tax transaction',error:e.message});}finally{c.release();}});
app.post('/api/tax/compliance/withholding',async(req,res)=>{const c=await db.getConnection();try{
 const profileId=Number(req.body.taxpayer_profile_id),propertyId=Number(req.body.property_id),base=taxRound(req.body.taxable_base),date=String(req.body.transaction_date||new Date().toISOString().slice(0,10)),agent=String(req.body.withholding_agent_name||'').trim(),agentPin=String(req.body.withholding_agent_pin||'').trim()||null,certificate=String(req.body.certificate_number||'').trim()||null;
 if(!profileId||!propertyId||!(base>0)||!agent||!/^\d{4}-\d{2}-\d{2}$/.test(date))return res.status(400).json({message:'Taxpayer, property, date, rent amount and withholding agent name are required.'});
 await c.beginTransaction();const [p]=await c.query(`SELECT tp.*,pts.property_use,pts.rental_tax_regime FROM tax_taxpayer_profiles tp JOIN tax_property_settings pts ON pts.taxpayer_profile_id=tp.id AND pts.property_id=? AND pts.is_current=1 WHERE tp.id=? AND tp.is_active=1`,[propertyId,profileId]);if(!p.length){await c.rollback();return res.status(400).json({message:'The property is not configured under this taxpayer.'});}
 const nonresident=p[0].residency_status==='non_resident';let rate=nonresident?30:(p[0].property_use==='commercial'?10:(String(p[0].rental_tax_regime).toUpperCase()==='MRI'?7.5:10));
 const tax=taxRound(base*rate/100),y=Number(date.slice(0,4)),m=Number(date.slice(5,7));const [r]=await c.query(`INSERT INTO tax_compliance_transactions(taxpayer_profile_id,property_id,tax_type,transaction_date,period_year,period_month,counterparty_name,counterparty_pin,taxable_base,rate_percent,tax_amount,status,notes,created_by) VALUES(?,?, 'WHT_RENT',?,?,?,?,?,?,?,?,'posted',?,?)`,[profileId,propertyId,date.slice(0,10),y,m,agent,agentPin,base,rate,tax,'Rent withholding record; confirm withholding-agent appointment and current applicable rate.',req.auth.id]);
 await c.query(`INSERT INTO tax_withholding_certificates(compliance_transaction_id,certificate_number,withholding_agent_name,withholding_agent_pin,certificate_date) VALUES(?,?,?,?,?)`,[r.insertId,certificate,agent,agentPin,date]);
 await c.query(`INSERT INTO tax_audit_log(action,actor_user_id,details_json) VALUES('rent_withholding_recorded',?,?)`,[req.auth.id,JSON.stringify({transaction_id:r.insertId,taxpayer_profile_id:profileId,property_id:propertyId,rate,tax})]);await c.commit();res.status(201).json({message:'Rent withholding recorded. Verify agent appointment and obtain the official KRA certificate/remittance evidence.',id:r.insertId,rate_percent:rate,tax_amount:tax});
 }catch(e){try{await c.rollback()}catch(_){}res.status(500).json({message:'Could not record withholding tax',error:e.message});}finally{c.release();}});
app.post('/api/tax/credit-notes',async(req,res)=>{const c=await db.getConnection();try{
 const invoiceId=Number(req.body.tax_invoice_id),number=String(req.body.credit_note_number||'').trim(),date=String(req.body.credit_date||new Date().toISOString().slice(0,10)),reason=String(req.body.reason||'').trim(),base=taxRound(req.body.taxable_amount),vat=taxRound(req.body.vat_amount);
 if(!invoiceId||!number||!reason||!(base>0)||!/^\d{4}-\d{2}-\d{2}$/.test(date))return res.status(400).json({message:'Original tax invoice, unique credit note number, date, reason and positive credit amount are required.'});
 await c.beginTransaction();const [inv]=await c.query('SELECT * FROM tax_invoices WHERE id=? FOR UPDATE',[invoiceId]);if(!inv.length){await c.rollback();return res.status(404).json({message:'Original tax invoice not found.'});}
 const [prior]=await c.query(`SELECT COALESCE(SUM(taxable_amount),0) base,COALESCE(SUM(vat_amount),0) vat FROM tax_credit_notes WHERE original_tax_invoice_id=?`,[invoiceId]);if(base>Number(inv[0].taxable_amount)-Number(prior[0].base)+0.001||vat>Number(inv[0].vat_amount)-Number(prior[0].vat)+0.001){await c.rollback();return res.status(400).json({message:'Credit note exceeds the remaining uncredited taxable or VAT amount.'});}
 const total=taxRound(base+vat);const [r]=await c.query(`INSERT INTO tax_credit_notes(original_tax_invoice_id,credit_note_number,credit_date,reason,taxable_amount,vat_amount,total_amount,created_by) VALUES(?,?,?,?,?,?,?,?)`,[invoiceId,number,date,reason,base,vat,total,req.auth.id]);
 if(base>0)await insertJournal(c,{entryDate:date,description:`Revenue reversal for credit note ${number}`,sourceType:'tax_credit_base',sourceId:r.insertId,debitCode:'4000',creditCode:'1100',amount:base,propertyId:inv[0].property_id,createdBy:req.auth.id});if(vat>0)await insertJournal(c,{entryDate:date,description:`VAT reversal for credit note ${number}`,sourceType:'tax_credit_vat',sourceId:r.insertId,debitCode:'2300',creditCode:'1100',amount:vat,propertyId:inv[0].property_id,createdBy:req.auth.id});
 await c.query(`INSERT INTO tax_audit_log(tax_invoice_id,action,actor_user_id,details_json) VALUES(?,'credit_note_created',?,?)`,[invoiceId,req.auth.id,JSON.stringify({credit_note_id:r.insertId,number,base,vat,total,issuer:inv[0].invoice_issuer,pin:inv[0].taxpayer_pin_snapshot})]);await c.commit();res.status(201).json({message:'Credit note recorded against the original taxpayer and invoice. Submit through the same eTIMS solution that issued the original when certified.',id:r.insertId,total_amount:total});
 }catch(e){try{await c.rollback()}catch(_){}res.status(500).json({message:'Could not create credit note',error:e.code==='ER_DUP_ENTRY'?'Credit note number already exists.':e.message});}finally{c.release();}});
app.get('/api/tax/compliance/report',async(req,res)=>{try{
 const profileId=Number(req.query.taxpayer_profile_id),year=Number(req.query.year),month=Number(req.query.month);if(!profileId||!year||month<1||month>12)return res.status(400).json({message:'Choose taxpayer, year and month.'});
 const [p]=await db.query('SELECT id,legal_name,kra_pin,residency_status,tax_regime,vat_registered FROM tax_taxpayer_profiles WHERE id=?',[profileId]);if(!p.length)return res.status(404).json({message:'Taxpayer not found.'});
 const [rows]=await db.query(`SELECT tax_type,COUNT(*) transaction_count,SUM(taxable_base) taxable_base,SUM(tax_amount) tax_amount FROM tax_compliance_transactions WHERE taxpayer_profile_id=? AND period_year=? AND period_month=? AND status IN ('posted','paid') GROUP BY tax_type ORDER BY tax_type`,[profileId,year,month]);
 const [credits]=await db.query(`SELECT COALESCE(SUM(cn.taxable_amount),0) credit_base,COALESCE(SUM(cn.vat_amount),0) credit_vat FROM tax_credit_notes cn JOIN tax_invoices ti ON ti.id=cn.original_tax_invoice_id WHERE ti.taxpayer_profile_id=? AND YEAR(cn.credit_date)=? AND MONTH(cn.credit_date)=?`,[profileId,year,month]);
 const [filing]=await db.query('SELECT * FROM tax_period_filings WHERE taxpayer_profile_id=? AND period_year=? AND period_month=? ORDER BY id DESC LIMIT 1',[profileId,year,month]);res.json({taxpayer:p[0],year,month,transactions:rows,credit_notes:credits[0],filing:filing[0]||null,due_dates:{MRI:taxPeriodDue('MRI',year,month),VAT:taxPeriodDue('VAT',year,month),WHT:'Within five working days after deduction where applicable; verify the relevant withholding obligation.'},disclaimer:'Workpaper only. Confirm filing obligation, credits, rates and due dates against current KRA rules before filing.'});
 }catch(e){res.status(500).json({message:'Could not generate tax period report',error:e.message});}});
app.post('/api/tax/compliance/filings',async(req,res)=>{try{
 const profileId=Number(req.body.taxpayer_profile_id),type=String(req.body.tax_type||'').toUpperCase(),year=Number(req.body.period_year),month=Number(req.body.period_month),status=String(req.body.status||'prepared');if(!profileId||!['MRI','WHT_RENT','VAT','OTHER'].includes(type)||!year||month<1||month>12||!['open','prepared','filed','paid','amended'].includes(status))return res.status(400).json({message:'Invalid filing period details.'});
 const [sum]=await db.query(`SELECT COALESCE(SUM(taxable_base),0) base,COALESCE(SUM(tax_amount),0) tax FROM tax_compliance_transactions WHERE taxpayer_profile_id=? AND period_year=? AND period_month=? AND status IN ('posted','paid') AND ((?='VAT' AND tax_type IN ('VAT_OUTPUT','VAT_INPUT')) OR (?='MRI' AND tax_type='MRI') OR (?='WHT_RENT' AND tax_type='WHT_RENT') OR (?='OTHER' AND tax_type='OTHER'))`,[profileId,year,month,type,type,type,type]);
 const assessed=type==='VAT'?taxRound(Number(sum[0].tax)):taxRound(Number(sum[0].tax));const due=taxPeriodDue(type,year,month);
 await db.query(`INSERT INTO tax_period_filings(taxpayer_profile_id,tax_type,period_year,period_month,taxable_base,tax_assessed,tax_balance,filing_due_date,status,created_by) VALUES(?,?,?,?,?,?,?,?,?,?) ON DUPLICATE KEY UPDATE taxable_base=VALUES(taxable_base),tax_assessed=VALUES(tax_assessed),tax_balance=VALUES(tax_balance),filing_due_date=VALUES(filing_due_date),status=VALUES(status)`,[profileId,type,year,month,taxRound(sum[0].base),assessed,assessed,due,status,req.auth.id]);res.json({message:'Filing workpaper saved.',taxable_base:taxRound(sum[0].base),tax_assessed:assessed,due_date:due});
 }catch(e){res.status(500).json({message:'Could not save filing workpaper',error:e.message});}});


// ============================================================
// KLEA eTIMS OSCU SANDBOX WORKFLOW — credentials encrypted at rest.
// Uses the KRA OSCU v2.0 paths; production transmission is locked.
// ============================================================
const ETIMS_TEST_BASE = 'https://etims-api-sbx.kra.go.ke/etims-api';
const ETIMS_LIVE_BASE = 'https://etims-api.kra.go.ke/etims-api';
function etimsEncrypt(value){
 const keyHex=process.env.KLEA_ETIMS_ENCRYPTION_KEY||'';
 if(!/^[0-9a-fA-F]{64}$/.test(keyHex)) throw new Error('Set KLEA_ETIMS_ENCRYPTION_KEY to a random 32-byte hex key before saving eTIMS secrets.');
 const iv=crypto.randomBytes(12),cipher=crypto.createCipheriv('aes-256-gcm',Buffer.from(keyHex,'hex'),iv);
 const enc=Buffer.concat([cipher.update(String(value),'utf8'),cipher.final()]);
 return JSON.stringify({v:1,iv:iv.toString('base64'),tag:cipher.getAuthTag().toString('base64'),data:enc.toString('base64')});
}
function etimsDecrypt(value){
 if(!value)return null;const o=JSON.parse(value),key=Buffer.from(process.env.KLEA_ETIMS_ENCRYPTION_KEY||'','hex');
 if(key.length!==32)throw new Error('eTIMS encryption key is unavailable.');
 const d=crypto.createDecipheriv('aes-256-gcm',key,Buffer.from(o.iv,'base64'));d.setAuthTag(Buffer.from(o.tag,'base64'));
 return Buffer.concat([d.update(Buffer.from(o.data,'base64')),d.final()]).toString('utf8');
}
function etimsSafeDevice(row){return {...row,communication_key_enc:undefined,credentials_enc:undefined,has_communication_key:!!row.communication_key_enc,has_credentials:!!row.credentials_enc};}
async function etimsAudit(c,data){await c.query(`INSERT INTO tax_etims_audit(taxpayer_profile_id,device_id,submission_id,action,actor_user_id,details_json) VALUES(?,?,?,?,?,?)`,[data.profile||null,data.device||null,data.submission||null,data.action,data.actor||null,JSON.stringify(data.details||{})]);}
// KRA reference-data, registered service-item and automatic mapper extension.
function etimsDateTime(d=new Date()){const z=n=>String(n).padStart(2,'0');return `${d.getFullYear()}${z(d.getMonth()+1)}${z(d.getDate())}${z(d.getHours())}${z(d.getMinutes())}${z(d.getSeconds())}`;}
function etimsDate(d=new Date()){return etimsDateTime(d).slice(0,8);}
function etimsSqlDate(v){return v instanceof Date?`${v.getFullYear()}-${String(v.getMonth()+1).padStart(2,'0')}-${String(v.getDate()).padStart(2,'0')}`:String(v||'').slice(0,10);}
function etimsJson(v){if(!v)return {};return typeof v==='string'?JSON.parse(v):v;}
function etimsHasCode(node,code){if(!node||typeof node!=='object')return false;if(Array.isArray(node))return node.some(x=>etimsHasCode(x,code));if(String(node.cd??'')===String(code)&&node.useYn!=='N')return true;return Object.values(node).some(v=>etimsHasCode(v,code));}
async function etimsDeviceForProfile(c,profile,env='sandbox'){const [r]=await c.query(`SELECT * FROM tax_etims_devices WHERE taxpayer_profile_id=? AND environment=? AND device_status='initialized' AND approval_status='approved' ORDER BY id DESC LIMIT 1`,[profile,env]);return r[0]||null;}
async function etimsPost(d,path,body){const cmc=d.communication_key_enc?etimsDecrypt(d.communication_key_enc):null;if(!cmc)throw new Error('OSCU device has no stored communication key. Initialize it first.');const req={...body,tin:d.kra_pin,bhfId:d.branch_id,cmcKey:cmc};const rr=await fetch(`${d.api_base_url}/${path}`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(req),signal:AbortSignal.timeout(30000)});const out=await rr.json();if(!rr.ok||String(out.resultCd)!=='000')throw new Error(`KRA ${path} failed (${rr.status}): ${out.resultMsg||'No result message'}`);return out;}
app.post('/api/tax/etims/reference-data/sync',async(req,res)=>{const c=await db.getConnection();try{const profile=Number(req.body.taxpayer_profile_id);if(!profile)return res.status(400).json({message:'Select a taxpayer profile.'});const d=await etimsDeviceForProfile(c,profile,'sandbox');if(!d)return res.status(409).json({message:'An approved, initialized sandbox OSCU device is required.'});const [prior]=await c.query(`SELECT reference_type,result_datetime FROM tax_etims_reference_data WHERE taxpayer_profile_id=? AND device_id=?`,[profile,d.id]);const last=(type)=>prior.find(x=>x.reference_type===type)?.result_datetime||'20180101000000';const code=await etimsPost(d,'selectCodeList',{lastReqDt:last('codes')});const cls=await etimsPost(d,'selectItemClsList',{lastReqDt:last('classifications')});for(const [type,out] of [['codes',code],['classifications',cls]])await c.query(`INSERT INTO tax_etims_reference_data(taxpayer_profile_id,device_id,reference_type,result_datetime,response_json) VALUES(?,?,?,?,?) ON DUPLICATE KEY UPDATE result_datetime=VALUES(result_datetime),response_json=VALUES(response_json),synced_at=NOW()`,[profile,d.id,type,out.resultDt||etimsDateTime(),JSON.stringify(out)]);await etimsAudit(c,{profile,device:d.id,action:'kra_reference_data_synced',actor:req.auth.id,details:{code_classes:code.data?.codeList?.length||0,item_classifications:cls.data?.itemClsList?.length||0}});res.json({message:'KRA code lists and item classifications synchronized.',code_classes:code.data?.codeList?.length||0,item_classifications:cls.data?.itemClsList?.length||0});}catch(e){res.status(502).json({message:'Could not synchronize KRA reference data.',error:e.message});}finally{c.release();}});
app.get('/api/tax/etims/reference-data/:profileId',async(req,res)=>{try{const [r]=await db.query(`SELECT reference_type,result_datetime,synced_at,response_json FROM tax_etims_reference_data WHERE taxpayer_profile_id=? ORDER BY reference_type`,[Number(req.params.profileId)]);res.json({reference_data:r.map(x=>({reference_type:x.reference_type,result_datetime:x.result_datetime,synced_at:x.synced_at,response_json:x.response_json}))});}catch(e){res.status(500).json({message:'Could not load KRA reference data.',error:e.message});}});
app.post('/api/tax/etims/items',async(req,res)=>{const c=await db.getConnection();try{const b=req.body,profile=Number(b.taxpayer_profile_id),d=await etimsDeviceForProfile(c,profile,'sandbox');if(!d)return res.status(409).json({message:'An approved, initialized sandbox OSCU device is required.'});const fields=['klea_service_key','item_name','item_class_code','item_code','item_type_code','origin_country_code','package_unit_code','quantity_unit_code','tax_type_code','registration_id','registration_name','modifier_id','modifier_name'];for(const f of fields)if(!String(b[f]||'').trim())return res.status(400).json({message:`${f} is required. Use codes returned by KRA reference-data synchronization.`});const [refs]=await c.query(`SELECT reference_type,response_json FROM tax_etims_reference_data WHERE taxpayer_profile_id=? AND device_id=?`,[profile,d.id]);const cls=refs.find(x=>x.reference_type==='classifications'),codes=refs.find(x=>x.reference_type==='codes');if(!cls||!codes)return res.status(409).json({message:'Synchronize KRA code lists and item classifications before registering items.'});const classes=cls.response_json?.data?.itemClsList||[];if(!classes.some(x=>String(x.itemClsCd)===String(b.item_class_code)&&x.useYn!=='N'))return res.status(400).json({message:'Item classification code is not present in the latest KRA classification list.'});for(const [label,value] of [['item type',b.item_type_code],['origin country',b.origin_country_code],['packaging unit',b.package_unit_code],['quantity unit',b.quantity_unit_code],['tax type',b.tax_type_code]])if(!etimsHasCode(codes.response_json,value))return res.status(400).json({message:`The ${label} code is not present in the synchronized KRA code list.`});const [r]=await c.query(`INSERT INTO tax_etims_item_catalog(taxpayer_profile_id,device_id,klea_service_key,item_name,item_class_code,item_code,item_type_code,origin_country_code,package_unit_code,quantity_unit_code,tax_type_code,default_unit_price,insurance_applicable,registration_id,registration_name,modifier_id,modifier_name,registration_status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'draft') ON DUPLICATE KEY UPDATE item_name=VALUES(item_name),item_class_code=VALUES(item_class_code),item_code=VALUES(item_code),item_type_code=VALUES(item_type_code),origin_country_code=VALUES(origin_country_code),package_unit_code=VALUES(package_unit_code),quantity_unit_code=VALUES(quantity_unit_code),tax_type_code=VALUES(tax_type_code),default_unit_price=VALUES(default_unit_price),insurance_applicable=VALUES(insurance_applicable),registration_id=VALUES(registration_id),registration_name=VALUES(registration_name),modifier_id=VALUES(modifier_id),modifier_name=VALUES(modifier_name),registration_status='draft'`,[profile,d.id,String(b.klea_service_key).trim(),String(b.item_name).trim(),b.item_class_code,b.item_code,b.item_type_code,b.origin_country_code,b.package_unit_code,b.quantity_unit_code,b.tax_type_code,Number(b.default_unit_price||0),b.insurance_applicable==='Y'?'Y':'N',b.registration_id,b.registration_name,b.modifier_id,b.modifier_name]);res.status(201).json({message:'Klea service item saved. Submit registration to KRA when its details have been verified.',item_id:r.insertId||null});}catch(e){res.status(500).json({message:'Could not save service item.',error:e.message});}finally{c.release();}});
app.post('/api/tax/etims/items/:id/register',async(req,res)=>{const c=await db.getConnection();try{const id=Number(req.params.id);const [rows]=await c.query(`SELECT i.*,d.api_base_url,d.environment,d.kra_pin AS device_kra_pin,d.branch_id,d.device_status,d.approval_status,d.communication_key_enc FROM tax_etims_item_catalog i JOIN tax_etims_devices d ON d.id=i.device_id WHERE i.id=? AND i.registration_status IN ('draft','rejected')`,[id]);if(!rows.length)return res.status(404).json({message:'Draft service item not found.'});const x=rows[0];if(x.environment!=='sandbox'||x.device_status!=='initialized'||x.approval_status!=='approved')return res.status(409).json({message:'Only an approved initialized sandbox device can register items.'});const payload={itemClsCd:x.item_class_code,itemCd:x.item_code,itemTyCd:x.item_type_code,itemNm:x.item_name,orgnNatCd:x.origin_country_code,pkgUnitCd:x.package_unit_code,qtyUnitCd:x.quantity_unit_code,taxTyCd:x.tax_type_code,dftPrc:Number(x.default_unit_price),isrcAplcbYn:x.insurance_applicable,useYn:'Y',regrId:x.registration_id,regrNm:x.registration_name,modrId:x.modifier_id,modrNm:x.modifier_name};const out=await etimsPost(x,'saveItem',payload);await c.query(`UPDATE tax_etims_item_catalog SET registration_status='registered',kra_response_json=? WHERE id=?`,[JSON.stringify(out),id]);await etimsAudit(c,{profile:x.taxpayer_profile_id,device:x.device_id,action:'kra_item_registered',actor:req.auth.id,details:{item_id:id,item_code:x.item_code,resultCd:out.resultCd}});res.json({message:'KRA accepted the item registration request.',response:out});}catch(e){res.status(502).json({message:'KRA item registration was not confirmed.',error:e.message});}finally{c.release();}});
app.get('/api/tax/etims/items/:profileId',async(req,res)=>{try{const [items]=await db.query(`SELECT id,klea_service_key,item_name,item_class_code,item_code,item_type_code,origin_country_code,package_unit_code,quantity_unit_code,tax_type_code,default_unit_price,registration_status,active FROM tax_etims_item_catalog WHERE taxpayer_profile_id=? ORDER BY item_name`,[Number(req.params.profileId)]);res.json({items});}catch(e){res.status(500).json({message:'Could not load service items.',error:e.message});}});
function makeKleaEtimsSalesRequest({invoice,device,item,lines,credit,original}){
 const srcLines=(lines&&lines.length?lines:[{...item,description:item.item_name,quantity:1,taxable_amount:invoice.taxable_amount,vat_amount:invoice.vat_amount,total_amount:invoice.total_amount}]);
 if(!srcLines.length)throw new Error('At least one mapped invoice line is required.');
 const sign=credit?-1:1, bands={A:{base:0,vat:0,rate:null},B:{base:0,vat:0,rate:null},C:{base:0,vat:0,rate:null},D:{base:0,vat:0,rate:null},E:{base:0,vat:0,rate:null}};
 const itemList=srcLines.map((ln,i)=>{const band=String(ln.tax_type_code||ln.taxTyCd||'').toUpperCase();if(!bands[band])throw new Error(`Unsupported KRA tax band for line ${i+1}. Synchronize KRA code lists and configure the registered item mapping.`);const qty=Number(ln.quantity??ln.qty??1),base=Number(ln.taxable_amount??ln.taxblAmt),vat=Number(ln.vat_amount??ln.totTaxAmt??0),total=Number(ln.total_amount??ln.totAmt??base+vat);if(!(qty>0)||base<0||vat<0||Math.abs(base+vat-total)>0.02)throw new Error(`Line ${i+1} has invalid quantity or unreconciled amounts.`);const rate=base?Number((vat/base*100).toFixed(4)):0;const b=bands[band];b.base+=base;b.vat+=vat;if(b.rate===null)b.rate=rate;else if(Math.abs(b.rate-rate)>0.02)throw new Error(`KRA tax band ${band} has inconsistent tax rates across lines. Use separate tax bands for different rates.`);const unitPrice=Number(ln.unit_price??ln.prc??(base/qty)),discount=Number(ln.discount_amount??ln.dcAmt??0),gross=unitPrice*qty;if(discount<0||Math.abs(gross-discount-base)>0.03)throw new Error(`Line ${i+1} gross amount less discount must equal its taxable amount.`);return {itemSeq:i+1,itemClsCd:ln.item_class_code||ln.itemClsCd,itemCd:ln.item_code||ln.itemCd,itemNm:String(ln.description||ln.item_name||ln.itemNm).slice(0,200),pkgUnitCd:ln.package_unit_code||ln.pkgUnitCd,pkg:Number(ln.package_quantity??ln.pkg??qty),qtyUnitCd:ln.quantity_unit_code||ln.qtyUnitCd,qty,prc:unitPrice,splyAmt:sign*gross,dcRt: gross?Number((discount/gross*100).toFixed(2)):0,dcAmt:sign*discount,taxTyCd:band,taxblAmt:sign*base,totTaxAmt:sign*vat,totAmt:sign*total};});
 const base=srcLines.reduce((a,x)=>a+Number(x.taxable_amount??x.taxblAmt),0),vat=srcLines.reduce((a,x)=>a+Number(x.vat_amount??x.totTaxAmt??0),0),total=base+vat;
 if(Math.abs(base-Number(credit?credit.taxable_amount:invoice.taxable_amount))>0.02||Math.abs(vat-Number(credit?credit.vat_amount:invoice.vat_amount))>0.02)throw new Error('Mapped line totals do not match the tax invoice/credit-note totals.');
 const req={tin:device.kra_pin,bhfId:device.branch_id,trdInvcNo:String(credit?credit.credit_note_number:`KLEA-${invoice.id}`).slice(0,50),invcNo:credit?(1000000000+Number(credit.id||invoice.id)):Number(invoice.id),orgInvcNo:credit?Number(original.request_json?.invcNo||0):0,salesTyCd:'N',rcptTyCd:credit?'R':'S',salesSttsCd:'02',cfmDt:etimsDateTime(),salesDt:credit?etimsSqlDate(credit.credit_date).replace(/-/g,''):etimsDate(),...(credit?{rfdDt:etimsDateTime(new Date(`${etimsSqlDate(credit.credit_date)}T12:00:00`)),rfdRsnCd:credit.kra_reason_code}:{}),totItemCnt:itemList.length,taxblAmtA:0,taxblAmtB:0,taxblAmtC:0,taxblAmtD:0,taxblAmtE:0,taxRtA:0,taxRtB:0,taxRtC:0,taxRtD:0,taxRtE:0,taxAmtA:0,taxAmtB:0,taxAmtC:0,taxAmtD:0,taxAmtE:0,totTaxblAmt:sign*base,totTaxAmt:sign*vat,totAmt:sign*total,prchrAcptcYn:'N',remark:credit?`Credit note ${credit.credit_note_number}: ${credit.reason}`:'Klea property management invoice',regrId:srcLines[0].registration_id||item?.registration_id,regrNm:srcLines[0].registration_name||item?.registration_name,modrId:srcLines[0].modifier_id||item?.modifier_id,modrNm:srcLines[0].modifier_name||item?.modifier_name,receipt:{rcptPbctDt:etimsDateTime(),prchrAcptcYn:'N'},itemList};
 for(const [band,v] of Object.entries(bands)){req[`taxblAmt${band}`]=sign*v.base;req[`taxRt${band}`]=v.rate??0;req[`taxAmt${band}`]=sign*v.vat;}
 return req;
}
app.get('/api/tax/etims/invoice-lines/:invoiceId',async(req,res)=>{try{const id=Number(req.params.invoiceId);const [rows]=await db.query(`SELECT l.*,i.taxpayer_profile_id FROM tax_invoice_lines l JOIN tax_invoices i ON i.id=l.tax_invoice_id WHERE l.tax_invoice_id=? ORDER BY l.line_no`,[id]);res.json({lines:rows});}catch(e){res.status(500).json({message:'Could not load invoice service lines.',error:e.message});}});
app.put('/api/tax/etims/invoice-lines/:invoiceId',async(req,res)=>{const c=await db.getConnection();try{const id=Number(req.params.invoiceId),lines=req.body.lines;if(!Array.isArray(lines)||!lines.length)return res.status(400).json({message:'Provide at least one separately billed service line.'});if(lines.length>100)return res.status(400).json({message:'An invoice cannot contain more than 100 service lines.'});await c.beginTransaction();const [inv]=await c.query(`SELECT * FROM tax_invoices WHERE id=? FOR UPDATE`,[id]);if(!inv.length){await c.rollback();return res.status(404).json({message:'Tax invoice not found.'});}const [existing]=await c.query(`SELECT id,status FROM tax_etims_submissions WHERE tax_invoice_id=? AND environment='sandbox' AND document_type='invoice'`,[id]);if(existing.length){await c.rollback();return res.status(409).json({message:'Invoice lines are locked after an OSCU submission draft exists. Do not alter a submitted document.'});}const device=await etimsDeviceForProfile(c,inv[0].taxpayer_profile_id,'sandbox');if(!device){await c.rollback();return res.status(409).json({message:'An approved, initialized sandbox device is required to resolve registered item mappings.'});}let base=0,vat=0;const normalized=[];for(let n=0;n<lines.length;n++){const x=lines[n],key=String(x.service_key||'').trim().toUpperCase(),qty=Number(x.quantity),unit=Number(x.unit_price),discount=Number(x.discount_amount||0),taxable=Number(x.taxable_amount??(qty*unit-discount)),tax=Number(x.vat_amount);if(!key||!(qty>0)||unit<0||discount<0||taxable<0||tax<0||!Number.isFinite(taxable)||!Number.isFinite(tax)||Math.abs((qty*unit-discount)-taxable)>0.03)throw new Error(`Invalid values on service line ${n+1}. Gross quantity × unit price less discount must equal taxable amount.`);const [map]=await c.query(`SELECT * FROM tax_etims_item_catalog WHERE taxpayer_profile_id=? AND device_id=? AND klea_service_key=? AND registration_status='registered' AND active=1 LIMIT 1`,[inv[0].taxpayer_profile_id,device.id,key]);if(!map.length)throw new Error(`Service ${key} has no active KRA-registered item mapping for this taxpayer and device.`);const total=Number((taxable+tax).toFixed(2));base+=taxable;vat+=tax;normalized.push({line_no:n+1,service_key:key,description:String(x.description||map[0].item_name).slice(0,200),quantity:qty,unit_price:unit,discount_amount:discount,taxable_amount:taxable,vat_amount:tax,total_amount:total,item_class_code:map[0].item_class_code,item_code:map[0].item_code,item_name:map[0].item_name,package_unit_code:map[0].package_unit_code,quantity_unit_code:map[0].quantity_unit_code,tax_type_code:map[0].tax_type_code,registration_id:map[0].registration_id,registration_name:map[0].registration_name,modifier_id:map[0].modifier_id,modifier_name:map[0].modifier_name});}if(Math.abs(base-Number(inv[0].taxable_amount))>0.02||Math.abs(vat-Number(inv[0].vat_amount))>0.02){await c.rollback();return res.status(400).json({message:'Service line totals must exactly reconcile to the saved tax invoice taxable amount and VAT.',line_taxable:base,invoice_taxable:Number(inv[0].taxable_amount),line_vat:vat,invoice_vat:Number(inv[0].vat_amount)});}await c.query('DELETE FROM tax_invoice_lines WHERE tax_invoice_id=?',[id]);for(const x of normalized)await c.query(`INSERT INTO tax_invoice_lines(tax_invoice_id,line_no,service_key,description,quantity,unit_price,discount_amount,taxable_amount,vat_amount,total_amount,item_mapping_snapshot_json) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,[id,x.line_no,x.service_key,x.description,x.quantity,x.unit_price,x.discount_amount,x.taxable_amount,x.vat_amount,x.total_amount,JSON.stringify(x)]);await etimsAudit(c,{profile:inv[0].taxpayer_profile_id,device:device.id,action:'invoice_service_lines_saved',actor:req.auth.id,details:{invoice_id:id,line_count:normalized.length,taxable:base,vat}});await c.commit();res.json({message:`Saved ${normalized.length} separately billed service lines. Totals reconcile with the tax invoice.`,lines:normalized});}catch(e){try{await c.rollback()}catch(_){}res.status(400).json({message:'Could not save invoice service lines.',error:e.message});}finally{c.release();}});
app.post('/api/tax/etims/map-invoice/:invoiceId',async(req,res)=>{const c=await db.getConnection();try{const invoiceId=Number(req.params.invoiceId);await c.beginTransaction();const [inv]=await c.query(`SELECT * FROM tax_invoices WHERE id=? FOR UPDATE`,[invoiceId]);if(!inv.length){await c.rollback();return res.status(404).json({message:'Tax invoice not found.'});}const [prior]=await c.query(`SELECT id,status FROM tax_etims_submissions WHERE tax_invoice_id=? AND environment='sandbox' AND document_type='invoice'`,[invoiceId]);if(prior.length){await c.rollback();return res.status(409).json({message:'An OSCU invoice submission already exists.',submission_id:prior[0].id,status:prior[0].status});}const d=await etimsDeviceForProfile(c,inv[0].taxpayer_profile_id,'sandbox');if(!d){await c.rollback();return res.status(409).json({message:'No approved initialized sandbox OSCU device for the original invoice issuer.'});}const [rows]=await c.query(`SELECT * FROM tax_invoice_lines WHERE tax_invoice_id=? ORDER BY line_no`,[invoiceId]);if(!rows.length){await c.rollback();return res.status(409).json({message:'Add and save separately billed service lines before mapping this invoice.'});}const lines=[];for(const row of rows){const snap=etimsJson(row.item_mapping_snapshot_json);if(!snap.item_code||!snap.tax_type_code){await c.rollback();return res.status(409).json({message:`Service line ${row.line_no} is missing its KRA item mapping snapshot.`});}lines.push({...snap,quantity:Number(row.quantity),unit_price:Number(row.unit_price),description:row.description,taxable_amount:Number(row.taxable_amount),vat_amount:Number(row.vat_amount),total_amount:Number(row.total_amount)});}const payload=makeKleaEtimsSalesRequest({invoice:inv[0],device:d,lines});const key=crypto.createHash('sha256').update(`invoice:${invoiceId}:sandbox:${JSON.stringify(payload)}`).digest('hex');const [r]=await c.query(`INSERT INTO tax_etims_submissions(tax_invoice_id,device_id,taxpayer_profile_id,environment,document_type,status,idempotency_key,trader_invoice_number,request_json,created_by) VALUES(?,?,?,'sandbox','invoice','draft',?,?,?,?)`,[invoiceId,d.id,inv[0].taxpayer_profile_id,key,payload.trdInvcNo,JSON.stringify(payload),req.auth.id]);await etimsAudit(c,{profile:inv[0].taxpayer_profile_id,device:d.id,submission:r.insertId,action:'invoice_payload_mapped',actor:req.auth.id,details:{invoice_id:invoiceId,line_count:lines.length,service_keys:lines.map(x=>x.service_key)}});await c.commit();res.status(201).json({message:`Generated OSCU request with ${lines.length} separately mapped service lines. Review and validate before submission.`,submission_id:r.insertId,payload_preview:payload});}catch(e){try{await c.rollback()}catch(_){}res.status(500).json({message:'Could not map tax invoice.',error:e.message});}finally{c.release();}});
app.post('/api/tax/etims/map-credit-note/:creditNoteId',async(req,res)=>{const c=await db.getConnection();try{const id=Number(req.params.creditNoteId);await c.beginTransaction();const [cn]=await c.query(`SELECT cn.*,ti.id AS original_tax_invoice_id,ti.taxpayer_profile_id,ti.taxpayer_legal_name_snapshot,ti.taxpayer_pin_snapshot,ti.taxable_amount AS original_taxable_amount,ti.vat_amount AS original_vat_amount,ti.total_amount AS original_total_amount,ti.currency FROM tax_credit_notes cn JOIN tax_invoices ti ON ti.id=cn.original_tax_invoice_id WHERE cn.id=? FOR UPDATE`,[id]);if(!cn.length){await c.rollback();return res.status(404).json({message:'Credit note not found.'});}const [orig]=await c.query(`SELECT * FROM tax_etims_submissions WHERE tax_invoice_id=? AND environment='sandbox' AND document_type='invoice' AND status='accepted' ORDER BY id DESC LIMIT 1 FOR UPDATE`,[cn[0].original_tax_invoice_id]);if(!orig.length){await c.rollback();return res.status(409).json({message:'Credit note can only be submitted after the original OSCU invoice has been accepted by KRA.'});}const original=orig[0];const [deviceRows]=await c.query(`SELECT * FROM tax_etims_devices WHERE id=? AND taxpayer_profile_id=? AND environment='sandbox' AND device_status='initialized' AND approval_status='approved'`,[original.device_id,original.taxpayer_profile_id]);const d=deviceRows[0]||null;if(!d){await c.rollback();return res.status(409).json({message:'The original taxpayer OSCU device is unavailable. Credit note must use the same taxpayer and OSCU device as the accepted original.'});}
// Credit-note lines are reconstructed from the exact accepted original itemList; no generic RENTAL mapping is assumed.
const [already]=await c.query(`SELECT id,status FROM tax_etims_submissions WHERE credit_note_id=? AND environment='sandbox'`,[id]);if(already.length){await c.rollback();return res.status(409).json({message:'This credit note already has an OSCU submission.',submission_id:already[0].id,status:already[0].status});}const reasonCode=String(req.body.kra_reason_code||'').trim();if(!['01','02','03','04','05','06'].includes(reasonCode)){await c.rollback();return res.status(400).json({message:'Choose a valid KRA credit-note reason code: 01 Missing Quantity, 02 Missing data, 03 Damaged, 04 Wasted, 05 Raw Material Shortage, or 06 Refund.'});}cn[0].kra_reason_code=reasonCode;const originalPayload=etimsJson(original.request_json);const originalLines=Array.isArray(originalPayload.itemList)?originalPayload.itemList:[];if(!originalLines.length){await c.rollback();return res.status(409).json({message:'The accepted original invoice has no stored item lines; cannot safely generate a matching credit note.'});}const originalBase=Number(cn[0].original_taxable_amount);const ratio=Number(cn[0].taxable_amount)/originalBase;if(!(ratio>0&&ratio<=1)){await c.rollback();return res.status(400).json({message:'Credit amount must be positive and cannot exceed the original taxable amount.'});}const creditLines=originalLines.map((ol,i)=>{const base=Number((Number(ol.taxblAmt||0)*ratio).toFixed(2)),vat=Number((Number(ol.totTaxAmt||0)*ratio).toFixed(2)),quantity=Number((Number(ol.qty||1)*ratio).toFixed(4)),unitPrice=Number(ol.prc||base),discount=Number((Number(ol.dcAmt||0)*ratio).toFixed(2));return {item_class_code:ol.itemClsCd,item_code:ol.itemCd,item_name:ol.itemNm,description:ol.itemNm,package_unit_code:ol.pkgUnitCd,quantity_unit_code:ol.qtyUnitCd,tax_type_code:ol.taxTyCd,registration_id:originalPayload.regrId,registration_name:originalPayload.regrNm,modifier_id:originalPayload.modrId,modifier_name:originalPayload.modrNm,quantity,unit_price:unitPrice,discount_amount:discount,taxable_amount:base,vat_amount:vat,total_amount:Number((base+vat).toFixed(2))};});const lastCreditLine=creditLines[creditLines.length-1];lastCreditLine.taxable_amount=Number((lastCreditLine.taxable_amount+Number(cn[0].taxable_amount)-creditLines.reduce((a,x)=>a+x.taxable_amount,0)).toFixed(2));lastCreditLine.vat_amount=Number((lastCreditLine.vat_amount+Number(cn[0].vat_amount)-creditLines.reduce((a,x)=>a+x.vat_amount,0)).toFixed(2));lastCreditLine.discount_amount=Number((lastCreditLine.quantity*lastCreditLine.unit_price-lastCreditLine.taxable_amount).toFixed(2));lastCreditLine.total_amount=Number((lastCreditLine.taxable_amount+lastCreditLine.vat_amount).toFixed(2));const payload=makeKleaEtimsSalesRequest({invoice:cn[0],device:d,lines:creditLines,credit:cn[0],original:{...original,request_json:originalPayload}});const key=crypto.createHash('sha256').update(`credit:${id}:sandbox:${JSON.stringify(payload)}`).digest('hex');const [r]=await c.query(`INSERT INTO tax_etims_submissions(tax_invoice_id,credit_note_id,original_submission_id,device_id,taxpayer_profile_id,environment,document_type,status,idempotency_key,trader_invoice_number,request_json,created_by) VALUES(?,?,?, ?,?,'sandbox','credit_note','draft',?,?,?,?)`,[cn[0].original_tax_invoice_id,id,original.id,d.id,original.taxpayer_profile_id,key,payload.trdInvcNo,JSON.stringify(payload),req.auth.id]);await c.query(`UPDATE tax_credit_notes SET etims_status='queued',etims_submission_id=?,kra_reason_code=? WHERE id=?`,[r.insertId,reasonCode,id]);await etimsAudit(c,{profile:original.taxpayer_profile_id,device:d.id,submission:r.insertId,action:'credit_note_payload_mapped',actor:req.auth.id,details:{credit_note_id:id,original_submission_id:original.id,original_kra_invoice_number:originalPayload.invcNo,kra_reason_code:reasonCode}});await c.commit();res.status(201).json({message:'Credit-note OSCU request generated using the accepted original invoice taxpayer and device. Validate before submission.',submission_id:r.insertId,payload_preview:payload});}catch(e){try{await c.rollback()}catch(_){}res.status(500).json({message:'Could not map credit note.',error:e.message});}finally{c.release();}});
app.get('/api/tax/etims/setup',async(req,res)=>{try{
 const [devices]=await db.query(`SELECT d.*,tp.legal_name taxpayer_name FROM tax_etims_devices d JOIN tax_taxpayer_profiles tp ON tp.id=d.taxpayer_profile_id ORDER BY d.id DESC`);
 const [submissions]=await db.query(`SELECT s.*,tp.legal_name taxpayer_name,tp.kra_pin,p.name property_name FROM tax_etims_submissions s JOIN tax_taxpayer_profiles tp ON tp.id=s.taxpayer_profile_id JOIN tax_invoices ti ON ti.id=s.tax_invoice_id LEFT JOIN properties p ON p.id=ti.property_id ORDER BY s.id DESC LIMIT 150`);
 const [profiles]=await db.query(`SELECT id,legal_name,kra_pin,owner_type,landlord_id FROM tax_taxpayer_profiles WHERE is_active=1 ORDER BY legal_name`);
 const [attempts]=await db.query(`SELECT a.*,s.tax_invoice_id FROM tax_etims_attempts a JOIN tax_etims_submissions s ON s.id=a.submission_id ORDER BY a.id DESC LIMIT 100`);
 const [items]=await db.query(`SELECT i.*,tp.legal_name taxpayer_name FROM tax_etims_item_catalog i JOIN tax_taxpayer_profiles tp ON tp.id=i.taxpayer_profile_id ORDER BY i.id DESC`);
 const [creditNotes]=await db.query(`SELECT cn.id,cn.credit_note_number,cn.credit_date,cn.reason,cn.taxable_amount,cn.vat_amount,cn.total_amount,cn.etims_status,cn.original_tax_invoice_id,ti.taxpayer_legal_name_snapshot taxpayer_name,ti.taxpayer_pin_snapshot taxpayer_pin FROM tax_credit_notes cn JOIN tax_invoices ti ON ti.id=cn.original_tax_invoice_id ORDER BY cn.id DESC LIMIT 100`);
 res.json({devices:devices.map(etimsSafeDevice),submissions,profiles,attempts,items,credit_notes:creditNotes,production_enabled:process.env.KLEA_ETIMS_PRODUCTION_ENABLED==='1'});
 }catch(e){res.status(500).json({message:'Could not load eTIMS workflow.',error:e.message});}});
app.post('/api/tax/etims/devices',async(req,res)=>{try{
 const profile=Number(req.body.taxpayer_profile_id),env=String(req.body.environment||'sandbox'),branch=String(req.body.branch_id||'').trim(),serial=String(req.body.device_serial||'').trim(),pin=String(req.body.kra_pin||'').trim().toUpperCase(),approval=String(req.body.approval_status||'not_applied');
 if(!Number.isInteger(profile)||profile<1||!['sandbox','production'].includes(env)||!/^[A-Z0-9]{9,11}$/.test(pin)||!/^[0-9A-Z]{2}$/.test(branch)||!serial)return res.status(400).json({message:'Enter a valid taxpayer, KRA PIN, two-character branch ID and device serial; select sandbox or production.'});
 if(env==='production'&&process.env.KLEA_ETIMS_PRODUCTION_ENABLED!=='1')return res.status(403).json({message:'Production eTIMS is locked. KRA certification, production approval and explicit deployment authorization are required.'});
 const [tp]=await db.query('SELECT * FROM tax_taxpayer_profiles WHERE id=? AND kra_pin=? AND is_active=1',[profile,pin]);if(!tp.length)return res.status(400).json({message:'The PIN must match the selected active Klea/landlord taxpayer profile.'});
 const base=env==='sandbox'?ETIMS_TEST_BASE:ETIMS_LIVE_BASE;
 const [r]=await db.query(`INSERT INTO tax_etims_devices(taxpayer_profile_id,environment,solution_type,kra_pin,branch_id,device_serial,approval_status,api_base_url,created_by) VALUES(?,?,'OSCU',?,?,?,?,?,?) ON DUPLICATE KEY UPDATE approval_status=VALUES(approval_status),api_base_url=VALUES(api_base_url),updated_at=NOW()`,[profile,env,pin,branch,serial,approval,base,req.auth.id]);
 await etimsAudit(db,{profile,action:'device_configuration_saved',actor:req.auth.id,details:{environment:env,branch_id:branch,device_serial:serial,approval_status:approval}});
 res.status(201).json({message:'OSCU device profile saved. It is not yet verified with KRA.',id:r.insertId||null});
 }catch(e){res.status(500).json({message:'Could not save OSCU device profile.',error:e.message});}});
app.post('/api/tax/etims/devices/:id/initialize',async(req,res)=>{const c=await db.getConnection();try{
 const id=Number(req.params.id);const [rows]=await c.query('SELECT * FROM tax_etims_devices WHERE id=? FOR UPDATE',[id]);if(!rows.length)return res.status(404).json({message:'OSCU device not found.'});const d=rows[0];
 if(d.environment!=='sandbox')return res.status(403).json({message:'Only sandbox initialization is enabled in this foundation.'});
 if(d.approval_status!=='approved')return res.status(409).json({message:'Record KRA OSCU service/device approval before initialization.'});
 await c.query(`UPDATE tax_etims_devices SET device_status='initialization_pending' WHERE id=?`,[id]);
 const payload={tin:d.kra_pin,bhfId:d.branch_id,dvcSrlNo:d.device_serial};
 // Preflight encryption before contacting KRA so an initialized key can never be lost.
 etimsEncrypt('preflight');
 let response,httpStatus;try{const r=await fetch(`${d.api_base_url}/selectInitOsdcInfo`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload),signal:AbortSignal.timeout(25000)});httpStatus=r.status;response=await r.json();}catch(net){await c.query(`UPDATE tax_etims_devices SET device_status='verification_failed',last_result_message=? WHERE id=?`,[String(net.message).slice(0,900),id]);await etimsAudit(c,{profile:d.taxpayer_profile_id,device:id,action:'initialization_transport_error',actor:req.auth.id,details:{request:payload,error:String(net.message)}});return res.status(502).json({message:'KRA sandbox initialization could not be confirmed. Check connection and review device status before retrying.',error:net.message});}
 const code=String(response.resultCd??response.resultCode??'');const ok=httpStatus>=200&&httpStatus<300&&code==='000';
 const data=response.data||response;const info=data.info||data;const cmc=info.cmcKey||info.cmc_key||null;
 await c.query(`UPDATE tax_etims_devices SET device_status=?,communication_key_enc=?,last_initialized_at=NOW(),last_verified_at=IF(?='1',NOW(),last_verified_at),last_result_code=?,last_result_message=? WHERE id=?`,[ok&&cmc?'initialized':(ok?'initialization_pending':'verification_failed'),cmc?etimsEncrypt(cmc):null,ok&&cmc?'1':'0',code||null,String(response.resultMsg||response.message||'No result message').slice(0,1000),id]);
 const auditResponse=JSON.parse(JSON.stringify(response));if(auditResponse.data?.info){delete auditResponse.data.info.cmcKey;delete auditResponse.data.info.cmc_key;}delete auditResponse.cmcKey;delete auditResponse.cmc_key;
 await etimsAudit(c,{profile:d.taxpayer_profile_id,device:id,action:ok?'initialization_response':'initialization_rejected',actor:req.auth.id,details:{request:payload,response:auditResponse,http_status:httpStatus,communication_key_received:!!cmc}});
 res.status(ok?200:422).json({message:ok?(cmc?'OSCU device initialized and communication key securely stored.':'KRA returned success, but no communication key was present; verify the response and specification.'):String(response.resultMsg||'KRA rejected device initialization.'),result_code:code,response:auditResponse,device_status:ok&&cmc?'initialized':(ok?'initialization_pending':'verification_failed')});
 }catch(e){try{await c.rollback()}catch(_){}res.status(500).json({message:'OSCU initialization failed.',error:e.message});}finally{c.release();}});
app.post('/api/tax/etims/submissions',async(req,res)=>{const c=await db.getConnection();try{
 const invoiceId=Number(req.body.tax_invoice_id),env=String(req.body.environment||'sandbox'),payload=req.body.request_payload;
 if(!Number.isInteger(invoiceId)||invoiceId<1||!['sandbox','production'].includes(env)||!payload||typeof payload!=='object'||Array.isArray(payload))return res.status(400).json({message:'Select a tax invoice and provide the OSCU sales request JSON payload.'});
 if(env!=='sandbox')return res.status(403).json({message:'Production submissions are disabled in this foundation.'});
 await c.beginTransaction();const [inv]=await c.query('SELECT * FROM tax_invoices WHERE id=? FOR UPDATE',[invoiceId]);if(!inv.length){await c.rollback();return res.status(404).json({message:'Tax invoice not found.'});}
 const [device]=await c.query(`SELECT * FROM tax_etims_devices WHERE taxpayer_profile_id=? AND environment=? AND device_status='initialized' AND approval_status='approved' ORDER BY id DESC LIMIT 1`,[inv[0].taxpayer_profile_id,env]);if(!device.length){await c.rollback();return res.status(409).json({message:'No approved and initialized sandbox OSCU device exists for this invoice issuer.'});}
 const key=crypto.createHash('sha256').update(`${invoiceId}:${env}:${inv[0].taxpayer_pin_snapshot}:${inv[0].total_amount}`).digest('hex');
 const [existing]=await c.query('SELECT id,status FROM tax_etims_submissions WHERE tax_invoice_id=? AND environment=?',[invoiceId,env]);if(existing.length){await c.rollback();return res.status(409).json({message:'A submission record already exists for this invoice and environment. Review it instead of creating another.',submission_id:existing[0].id,status:existing[0].status});}
 const deviceKey=device[0].communication_key_enc?etimsDecrypt(device[0].communication_key_enc):null;if(!deviceKey){await c.rollback();return res.status(409).json({message:'Initialized device communication key is missing.'});}if(payload.cmcKey&&payload.cmcKey!==deviceKey){await c.rollback();return res.status(400).json({message:'Provided communication key does not match the selected initialized device.'});}delete payload.cmcKey;
 const traderNo=String(payload.trdInvcNo||'').trim();if(!traderNo){await c.rollback();return res.status(400).json({message:'OSCU request must include trdInvcNo. The TIS invoice number is not generated automatically until your invoice numbering convention is confirmed.'});}
 const [r]=await c.query(`INSERT INTO tax_etims_submissions(tax_invoice_id,device_id,taxpayer_profile_id,environment,document_type,status,idempotency_key,trader_invoice_number,request_json,created_by) VALUES(?,?,?,?,'invoice','draft',?,?,?,?)`,[invoiceId,device[0].id,inv[0].taxpayer_profile_id,env,key,traderNo,JSON.stringify(payload),req.auth.id]);
 await c.query(`UPDATE tax_invoices SET etims_status='queued' WHERE id=?`,[invoiceId]);await etimsAudit(c,{profile:inv[0].taxpayer_profile_id,device:device[0].id,submission:r.insertId,action:'submission_draft_created',actor:req.auth.id,details:{environment:env,trader_invoice_number:traderNo}});await c.commit();res.status(201).json({message:'Sandbox submission draft saved. Validate it before queueing.',submission_id:r.insertId,status:'draft'});
 }catch(e){try{await c.rollback()}catch(_){}res.status(500).json({message:'Could not create eTIMS submission.',error:e.message});}finally{c.release();}});
app.post('/api/tax/etims/submissions/:id/validate',async(req,res)=>{const c=await db.getConnection();try{
 const id=Number(req.params.id);await c.beginTransaction();const [rows]=await c.query('SELECT s.*,d.kra_pin,d.branch_id,d.device_status,d.communication_key_enc FROM tax_etims_submissions s JOIN tax_etims_devices d ON d.id=s.device_id WHERE s.id=? FOR UPDATE',[id]);if(!rows.length){await c.rollback();return res.status(404).json({message:'Submission not found.'});}const s=rows[0],p=s.request_json?JSON.parse(s.request_json):{};const errors=[];
 for(const f of ['tin','bhfId','trdInvcNo','invcNo','orgInvcNo','rcptTyCd','salesSttsCd','cfmDt','salesDt','totItemCnt'])if(p[f]===undefined||p[f]===null||String(p[f]).trim()==='')errors.push(`Missing required OSCU field: ${f}`);
 if(p.tin&&p.tin!==s.kra_pin)errors.push('Payload taxpayer PIN does not match selected property invoice issuer.');if(p.bhfId&&p.bhfId!==s.branch_id)errors.push('Payload branch does not match initialized OSCU device.');
 const cmc=s.communication_key_enc?etimsDecrypt(s.communication_key_enc):null;if(!cmc)errors.push('Device communication key is missing; initialize the device first.');
 if(!Array.isArray(p.itemList)||!p.itemList.length)errors.push('itemList is required; map the invoice lines using the current KRA OSCU sales schema.');
 const status=errors.length?'draft':'validated';await c.query('UPDATE tax_etims_submissions SET status=? WHERE id=?',[status,id]);await etimsAudit(c,{profile:s.taxpayer_profile_id,device:s.device_id,submission:id,action:'submission_validated',actor:req.auth.id,details:{valid:!errors.length,errors}});await c.commit();res.json({valid:!errors.length,errors,status,message:errors.length?'Submission validation found issues.':'Required identity, device and sales fields passed preliminary validation; this is not KRA acceptance.'});
 }catch(e){try{await c.rollback()}catch(_){}res.status(500).json({message:'Could not validate submission.',error:e.message});}finally{c.release();}});
app.post('/api/tax/etims/submissions/:id/queue',async(req,res)=>{try{const id=Number(req.params.id);const [r]=await db.query(`UPDATE tax_etims_submissions SET status='queued' WHERE id=? AND status='validated' AND environment='sandbox'`,[id]);if(!r.affectedRows)return res.status(409).json({message:'Only a validated sandbox submission can be queued.'});await etimsAudit(db,{submission:id,action:'submission_queued',actor:req.auth.id});res.json({message:'Submission queued for sandbox transmission.',status:'queued'});}catch(e){res.status(500).json({message:'Could not queue submission.',error:e.message});}});
app.post('/api/tax/etims/submissions/:id/submit',async(req,res)=>{const c=await db.getConnection();try{
 const id=Number(req.params.id);await c.beginTransaction();const [rows]=await c.query(`SELECT s.*,d.api_base_url,d.kra_pin,d.branch_id,d.device_status,d.communication_key_enc FROM tax_etims_submissions s JOIN tax_etims_devices d ON d.id=s.device_id WHERE s.id=? FOR UPDATE`,[id]);if(!rows.length){await c.rollback();return res.status(404).json({message:'Submission not found.'});}const s=rows[0];if(s.environment!=='sandbox'||s.status!=='queued'){await c.rollback();return res.status(409).json({message:'Only queued sandbox submissions can be transmitted.'});}
 const [prior]=await c.query('SELECT COUNT(*) n FROM tax_etims_attempts WHERE submission_id=?',[id]);if(Number(prior[0].n)>0){await c.rollback();return res.status(409).json({message:'A transmission attempt already exists. Do not retry automatically: inspect the attempt because KRA may have received it even if the connection failed.',status:s.status});}
 const payload=JSON.parse(s.request_json||'{}');const cmc=s.communication_key_enc?etimsDecrypt(s.communication_key_enc):null;if(!cmc||payload.tin!==s.kra_pin||payload.bhfId!==s.branch_id){await c.rollback();return res.status(422).json({message:'Payload identity/communication key does not match the initialized OSCU device.'});}
 payload.cmcKey=cmc;const redactedRequest=JSON.parse(s.request_json||'{}');
 await c.query(`UPDATE tax_etims_submissions SET status='submitting',submitted_at=NOW() WHERE id=?`,[id]);const [ar]=await c.query(`INSERT INTO tax_etims_attempts(submission_id,attempt_no,attempt_status,endpoint,request_json,started_at) VALUES(?,1,'started','/saveTrnsSalesOsdc',?,NOW())`,[id,JSON.stringify(redactedRequest)]);await c.commit();
 let response,httpStatus;try{const rr=await fetch(`${s.api_base_url}/saveTrnsSalesOsdc`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload),signal:AbortSignal.timeout(30000)});httpStatus=rr.status;response=await rr.json();}catch(net){await c.beginTransaction();await c.query(`UPDATE tax_etims_submissions SET status='needs_review',response_message=? WHERE id=?`,[String(net.message).slice(0,900),id]);await c.query(`UPDATE tax_etims_attempts SET attempt_status='ambiguous',result_message=?,completed_at=NOW() WHERE id=?`,[String(net.message).slice(0,900),ar.insertId]);await etimsAudit(c,{profile:s.taxpayer_profile_id,device:s.device_id,submission:id,action:'submission_transport_ambiguous',actor:req.auth.id,details:{error:String(net.message)}});await c.commit();return res.status(502).json({message:'Connection failed after transmission began. KRA receipt is unknown; do not retry until the sandbox status is checked.',status:'needs_review'});}
 const code=String(response.resultCd??''),ok=httpStatus>=200&&httpStatus<300&&code==='000';const rejected=httpStatus>=200&&httpStatus<300&&code!==''&&!ok;const status=ok?'accepted':(rejected?'rejected':'needs_review');
 await c.beginTransaction();await c.query(`UPDATE tax_etims_submissions SET status=?,response_json=?,response_code=?,response_message=?,official_receipt_number=?,internal_data=?,receipt_signature=?,acknowledged_at=NOW() WHERE id=?`,[status,JSON.stringify(response),code||null,String(response.resultMsg||'').slice(0,1000),response.data?.rcptNo||response.rcptNo||response.receiptNo||null,response.data?.intrlData||response.intrlData||null,response.data?.rcptSign||response.rcptSign||null,id]);await c.query(`UPDATE tax_etims_attempts SET attempt_status=?,response_json=?,http_status=?,result_code=?,result_message=?,completed_at=NOW() WHERE id=?`,[ok?'accepted':(rejected?'rejected':'ambiguous'),JSON.stringify(response),httpStatus,code||null,String(response.resultMsg||'').slice(0,1000),ar.insertId]);if(s.document_type==='credit_note'&&s.credit_note_id){await c.query('UPDATE tax_credit_notes SET etims_status=?,etims_credit_note_number=? WHERE id=?',[ok?'accepted':(rejected?'rejected':'submitted'),response.data?.rcptNo||response.rcptNo||null,s.credit_note_id]);}else{await c.query('UPDATE tax_invoices SET etims_status=? WHERE id=?',[ok?'accepted':(rejected?'rejected':'submitted'),s.tax_invoice_id]);}await etimsAudit(c,{profile:s.taxpayer_profile_id,device:s.device_id,submission:id,action:`submission_${status}`,actor:req.auth.id,details:{http_status:httpStatus,response}});await c.commit();res.status(ok?200:(rejected?422:502)).json({message:String(response.resultMsg||`KRA response: ${status}`),status,response});
 }catch(e){try{await c.rollback()}catch(_){}res.status(500).json({message:'Could not complete sandbox submission.',error:e.message});}finally{c.release();}});
app.get('/api/tax/etims/submissions/:id/attempts',async(req,res)=>{try{const [rows]=await db.query('SELECT * FROM tax_etims_attempts WHERE submission_id=? ORDER BY attempt_no',[Number(req.params.id)]);res.json({attempts:rows});}catch(e){res.status(500).json({message:'Could not load attempt history.'});}});

app.use(express.static(__dirname, { index: false, dotfiles: "ignore" }));

// ============================================================
// API NOT FOUND HANDLER
// ============================================================
app.use("/api", (req,res)=>res.status(404).json({message:"Klea Properties API endpoint not found",path:req.originalUrl}));



// ============================================================
// SCHEMA SAFETY FOR THE ADVANCED CRM FIELDS
// Keeps the existing database usable when the phase migration has
// not yet been manually applied. Existing data is preserved.
// ============================================================
async function ensureKleaSchema(){
    const addColumn = async (table, column, definition) => {
        const [found] = await db.query(`SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND COLUMN_NAME=? LIMIT 1`, [table,column]);
        if (!found.length) await db.query(`ALTER TABLE \`${table}\` ADD COLUMN \`${column}\` ${definition}`);
    };
    const statements = [
        ['properties','internal_uuid','CHAR(36) NULL'],
        ['properties','payment_method',"VARCHAR(120) DEFAULT 'Paybill'"],
        ['properties','payment_account','VARCHAR(160) NULL'],
        ['properties','management_fee_type',"ENUM('fixed','percentage','per_unit','airbnb_percentage') NOT NULL DEFAULT 'per_unit'"],
        ['properties','management_fee_value','DECIMAL(12,2) NOT NULL DEFAULT 0'],
        ['properties','is_deleted','TINYINT(1) NOT NULL DEFAULT 0'],
        ['units','is_deleted','TINYINT(1) NOT NULL DEFAULT 0'],
        ['tenants','is_deleted','TINYINT(1) NOT NULL DEFAULT 0'],
        ['utilities','property_id','INT NULL'],
        ['utilities','loan_amount','DECIMAL(12,2) NOT NULL DEFAULT 0'],
        ['utilities','monthly_total','DECIMAL(12,2) NOT NULL DEFAULT 0'],
        ['utilities','cleared','TINYINT(1) NOT NULL DEFAULT 0'],
        ['utilities','is_deleted','TINYINT(1) NOT NULL DEFAULT 0'],
        ['invoices','is_deleted','TINYINT(1) NOT NULL DEFAULT 0'],
        ['expenses','is_deleted','TINYINT(1) NOT NULL DEFAULT 0']
    ];
    for (const [table,column,definition] of statements) {
        try { await addColumn(table,column,definition); }
        catch(e) { if(e.code!=='ER_DUP_FIELDNAME') console.warn('Klea schema check:',e.message); }
    }
    // Backfill internal UUIDs on legacy properties without changing their numeric IDs or public IDs.
    try { await db.query("UPDATE properties SET internal_uuid=UUID() WHERE internal_uuid IS NULL OR internal_uuid=''"); }
    catch(e) { console.warn('Klea schema check (property UUID backfill):',e.message); }
    // Existing installations may have the older fixed/percentage ENUM.
    try { await db.query("ALTER TABLE properties MODIFY COLUMN management_fee_type ENUM('fixed','percentage','per_unit','airbnb_percentage') NOT NULL DEFAULT 'per_unit'"); }
    catch(e) { console.warn('Klea schema check:',e.message); }
    try {
        await db.query(`CREATE TABLE IF NOT EXISTS team_member_properties (id INT AUTO_INCREMENT PRIMARY KEY, team_member_id INT NOT NULL, property_id INT NOT NULL, UNIQUE KEY uq_team_property(team_member_id,property_id), FOREIGN KEY(team_member_id) REFERENCES team_members(id) ON DELETE CASCADE, FOREIGN KEY(property_id) REFERENCES properties(id) ON DELETE CASCADE) ENGINE=InnoDB`);
    } catch(e) { if(e.code!=='ER_TABLE_EXISTS_ERROR') console.warn('Klea schema check:',e.message); }
}

app.listen(3000, () => {
    console.log("Klea Properties backend running on port 3000");
});

ensureKleaSchema().catch((error) => {
    console.error("Klea schema initialization failed:", error.message);
});

