import http from "node:http";
import crypto from "node:crypto";
import express from "express";
import { bootstrap } from "@mercuryworkshop/proxy-bootstrap";

const PORT = process.env.PORT || 3030;
const PASSWORD = process.env.ACCESS_PASSWORD || "";
const SECRET = process.env.COOKIE_SECRET || PASSWORD + "-salt";
const token = crypto.createHmac("sha256", SECRET).update("ok:" + PASSWORD).digest("hex");

const cookieOf = (req, name) =>
	(req.headers.cookie || "")
		.split(";")
		.map((c) => c.trim().split("="))
		.find(([k]) => k === name)?.[1];
const isAuthed = (req) => !PASSWORD || cookieOf(req, "auth") === token;

const { routeRequest, routeUpgrade } = await bootstrap();
const app = express();

app.get("/healthz", (req, res) => res.send("ok"));

const loginPage = (err) => `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<body style="font-family:system-ui;background:#111;color:#eee;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0">
<form method="POST" action="/login" style="display:flex;flex-direction:column;gap:10px;width:min(320px,90vw)">
<h3 style="margin:0">Введите пароль</h3>
<input type="password" name="p" autofocus style="padding:12px;border-radius:8px;border:1px solid #444;background:#1c1c1c;color:#eee;font-size:16px">
<button style="padding:12px;border-radius:8px;border:0;background:#4f8cff;color:#fff;font-size:16px">Войти</button>
<div style="color:#f77">${err || ""}</div></form></body>`;

app.post("/login", express.urlencoded({ extended: false }), (req, res) => {
	if (req.body.p === PASSWORD) {
		res.setHeader("Set-Cookie", `auth=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=2592000`);
		return res.redirect("/");
	}
	res.status(401).send(loginPage("Неверный пароль"));
});

app.use((req, res, next) => {
	if (!isAuthed(req)) return res.status(401).send(loginPage(""));
	next();
});

app.use((req, res, next) => {
	if (routeRequest(req, res)) return;
	next();
});
app.use(express.static("public"));

const server = http.createServer(app);
server.on("upgrade", (req, socket, head) => {
	if (!isAuthed(req)) {
		socket.destroy();
		return;
	}
	routeUpgrade(req, socket, head);
});

server.listen(PORT, "0.0.0.0", () => console.log("Server is running on port " + PORT));
