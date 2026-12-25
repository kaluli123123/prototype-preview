// 用法: PAGE_PASSWORD=... node build.mjs <源 html>   只输出密文页 index.html,密码不落盘
import { webcrypto as c } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
const pw = process.env.PAGE_PASSWORD, src = process.argv[2];
if (!pw || !src) throw new Error('need PAGE_PASSWORD and source path');
const N = 2_000_000, salt = c.getRandomValues(new Uint8Array(16)), iv = c.getRandomValues(new Uint8Array(12));
const base = await c.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey']);
const key = await c.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: N }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
const ct = await c.subtle.encrypt({ name: 'AES-GCM', iv }, key, readFileSync(src));
const b = x => Buffer.from(x).toString('base64');
writeFileSync('index.html', `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow"><title>请输入密码</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f4f6f7;color:#1b2326;font:16px/1.5 system-ui,sans-serif}
form{width:min(320px,86vw)}label{font-weight:600}input,button{box-sizing:border-box;width:100%;min-height:48px;margin-top:12px;padding:0 14px;border-radius:10px;font:inherit}
input{border:1px solid #7b878c;background:#fff;color:inherit}button{border:0;background:#1b2326;color:#fff;font-weight:600}button:disabled{opacity:.6}p{min-height:24px;color:#b3261e}</style></head>
<body><form><label for="pw">请输入密码</label><input id="pw" type="password" autocomplete="current-password" required autofocus><button>进入</button><p role="alert"></p></form>
<script>(()=>{const D=${JSON.stringify({ s: b(salt), i: b(iv), d: b(ct) })},f=document.querySelector('form'),m=f.querySelector('p'),k=f.querySelector('button'),u=x=>Uint8Array.from(atob(x),c=>c.charCodeAt(0));
f.addEventListener('submit',async e=>{e.preventDefault();m.textContent='';k.disabled=true;k.textContent='正在打开…';let h;
try{const p=await crypto.subtle.importKey('raw',new TextEncoder().encode(f.pw.value),'PBKDF2',false,['deriveKey']);
const y=await crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt:u(D.s),iterations:${N}},p,{name:'AES-GCM',length:256},false,['decrypt']);
h=new TextDecoder().decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:u(D.i)},y,u(D.d)))}
catch(_){m.textContent='密码不对，请重新输入。';k.disabled=false;k.textContent='进入';f.pw.select();return}
document.open();document.write(h);document.close()})})()</script></body></html>
`);
