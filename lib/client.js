// Settings page for dsh-password-auth.
//
// Hand-written bundle: the only external dependency is React from the Host's
// module registry, so no build step is needed and the shipped file is readable.
window.__ModuleLoader__.load({
  id: "dsh-password-auth",
  factory: (require) => {
    const React = require("react");
    const h = React.createElement;
    const { useEffect, useState } = React;

    const NS = "dsh-password-auth";

    const EVENT_TEXT = {
      "login-ok": "登录成功",
      "login-failed": "密码错误",
      "login-locked": "触发锁定",
      "user-added": "添加账号",
      "password-changed": "修改密码",
      "user-removed": "删除账号",
      "logout-all": "全部下线",
    };

    const CSS = `
.dpa-card{border:1px solid var(--dsw-alias-settings-card-stroke, rgba(127,127,127,.25));border-radius:var(--dsw-radius-xl,14px);
  background:var(--dsw-alias-settings-card-fill, transparent);padding:16px;display:flex;flex-direction:column;gap:12px}
.dpa-title{margin:0;font-size:15px;font-weight:600;color:var(--dsw-alias-label-primary, inherit)}
.dpa-desc{margin:0;font-size:13px;line-height:1.6;color:var(--dsw-alias-label-tertiary, #8a857c)}
.dpa-section{font-size:13px;font-weight:600;margin-top:6px;color:var(--dsw-alias-label-secondary, inherit)}
.dpa-row{display:flex;align-items:center;justify-content:space-between;gap:12px;min-height:44px}
.dpa-row-label{font-size:13px;color:var(--dsw-alias-label-primary, inherit)}
.dpa-row-hint{font-size:12px;line-height:1.5;color:var(--dsw-alias-label-tertiary, #8a857c);margin-top:2px}
.dpa-field{display:flex;align-items:center;gap:10px;min-height:44px}
.dpa-field-label{flex:1;min-width:0;font-size:13px;color:var(--dsw-alias-label-secondary, inherit)}
.dpa-field-unit{flex:none;font-size:12px;color:var(--dsw-alias-label-tertiary, #8a857c)}
.dpa-users{display:flex;flex-direction:column;gap:8px;margin:0;padding:0;list-style:none}
.dpa-user{display:flex;align-items:center;gap:10px;padding:10px 12px;border-radius:10px;
  background:var(--dsw-alias-interactive-bg-hover, rgba(127,127,127,.08))}
.dpa-user-name{font-weight:600;font-size:13px}
.dpa-user-meta{font-size:12px;color:var(--dsw-alias-label-tertiary, #8a857c)}
.dpa-spacer{flex:1}
.dpa-btn{font:inherit;font-size:13px;padding:6px 12px;border-radius:8px;cursor:pointer;
  border:1px solid var(--dsw-alias-border-l2, rgba(127,127,127,.3));background:transparent;
  color:var(--dsw-alias-label-primary, inherit)}
.dpa-btn:hover:not(:disabled){background:var(--dsw-alias-interactive-bg-hover, rgba(127,127,127,.12))}
.dpa-btn:disabled{opacity:.5;cursor:default}
.dpa-btn-primary{border-color:transparent;background:var(--dsw-alias-state-business-primary, #4f7cff);color:#fff}
.dpa-btn-danger{color:var(--dsw-alias-state-error-primary, #d9534f);border-color:color-mix(in srgb, currentColor 45%, transparent)}
.dpa-form{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.dpa-input{box-sizing:border-box;font:inherit;font-size:13px;padding:7px 10px;border-radius:8px;min-width:0;
  border:1px solid var(--dsw-alias-border-l2, rgba(127,127,127,.3));background:var(--dsw-alias-bg-layer-1, transparent);
  color:var(--dsw-alias-label-primary, inherit)}
.dpa-input-num{width:84px;flex:none;text-align:right;font-variant-numeric:tabular-nums}
.dpa-error{font-size:13px;color:var(--dsw-alias-state-error-primary, #d9534f)}
.dpa-warn{margin:0;padding:9px 11px;border-radius:8px;font-size:12px;line-height:1.5;
  color:var(--dsw-alias-state-warn-primary, #8a5a00);
  background:color-mix(in srgb, var(--dsw-alias-state-warn-primary, #d9a600) 14%, transparent);
  border:1px solid color-mix(in srgb, var(--dsw-alias-state-warn-primary, #d9a600) 32%, transparent)}
.dpa-audit{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:6px}
.dpa-audit-row{display:grid;grid-template-columns:auto 1fr auto auto;gap:8px;align-items:baseline;
  font-size:12px;color:var(--dsw-alias-label-secondary, inherit)}
.dpa-audit-at,.dpa-audit-ip{color:var(--dsw-alias-label-tertiary, #8a857c);font-variant-numeric:tabular-nums}
.dpa-audit-user{font-weight:500}
.dpa-ok{font-size:13px;color:var(--dsw-alias-state-success-primary, #3fa45b)}
.dpa-path{font-family:var(--ds-font-family-code, monospace);font-size:11px;line-height:1.5;
  color:var(--dsw-alias-label-tertiary, #8a857c);overflow-wrap:anywhere}
@media (max-width:720px){
  .dpa-card{padding:14px;gap:10px}
  /* 16px keeps iOS from zooming when a field gets focus. */
  .dpa-input{font-size:16px}
  .dpa-input-num{width:96px}
  .dpa-form{flex-direction:column;align-items:stretch}
  .dpa-form .dpa-input{width:100%}
  .dpa-form .dpa-btn{width:100%}
  .dpa-row{flex-wrap:wrap;gap:10px}
  .dpa-row .dpa-btn{min-height:44px;padding:10px 14px}
  .dpa-field{min-height:48px;gap:8px}
  /* Username and date on the first line, full-width buttons under them. */
  .dpa-user{flex-wrap:wrap;gap:4px 10px;padding:12px}
  .dpa-user .dpa-spacer{flex-basis:100%;height:0}
  .dpa-user .dpa-btn{flex:1 1 calc(50% - 5px);min-height:42px}
  .dpa-user .dpa-input{flex:1 1 100%;width:100%}
  .dpa-audit-row{grid-template-columns:auto 1fr;row-gap:2px}
  .dpa-audit-ip{grid-column:2}
}
`;


    function ensureStyle() {
      if (typeof document === "undefined") return;
      if (document.querySelector('style[data-dsh-password-auth="1"]')) return;
      const node = document.createElement("style");
      node.setAttribute("data-dsh-password-auth", "1");
      node.textContent = CSS;
      document.head.appendChild(node);
    }

    async function callApi(path, init) {
      const response = await fetch(`/dsh-password-auth${path}`, {
        credentials: "same-origin",
        cache: "no-store",
        headers: init?.body ? { "content-type": "application/json" } : undefined,
        ...init,
      });
      let data = null;
      try {
        data = await response.json();
      } catch {
        data = null;
      }
      if (!response.ok || !data || data.ok === false) {
        throw new Error((data && data.error) || `请求失败（HTTP ${response.status}）`);
      }
      return data;
    }

    function Switch({ checked, onChange, disabled }) {
      return h("input", {
        type: "checkbox",
        role: "switch",
        checked: !!checked,
        disabled: !!disabled,
        onChange: (event) => onChange(event.target.checked),
        style: {
          width: 36,
          height: 20,
          accentColor: "var(--dsw-alias-state-business-primary, #4f7cff)",
          cursor: disabled ? "default" : "pointer",
        },
      });
    }

    function Settings() {
      const [state, setState] = useState(null);
      const [error, setError] = useState("");
      const [notice, setNotice] = useState("");
      const [busy, setBusy] = useState("");
      const [newUser, setNewUser] = useState("");
      const [newPassword, setNewPassword] = useState("");
      const [editing, setEditing] = useState("");
      const [editPassword, setEditPassword] = useState("");
      const [tuning, setTuning] = useState(null);
      const [audit, setAudit] = useState([]);

      const adopt = (data) => {
        setState(data);
        setTuning({
          cookieMaxAgeDays: data.cookieMaxAgeDays,
          maxFailures: data.maxFailures,
          lockoutMinutes: data.lockoutMinutes,
        });
      };

      const loadAudit = async () => {
        try {
          const data = await callApi("/audit?limit=20");
          setAudit(Array.isArray(data.entries) ? data.entries : []);
        } catch {
          setAudit([]);
        }
      };

      const load = async () => {
        setError("");
        try {
          adopt(await callApi("/status"));
          await loadAudit();
        } catch (e) {
          setError(e.message);
        }
      };

      useEffect(() => {
        ensureStyle();
        load();
      }, []);

      const run = async (key, work) => {
        setBusy(key);
        setError("");
        setNotice("");
        try {
          adopt(await work());
          await loadAudit();
        } catch (e) {
          setError(e.message);
        } finally {
          setBusy("");
        }
      };

      const saveSetting = (patch) =>
        run("settings", () => callApi("/settings", { method: "POST", body: JSON.stringify(patch) }));

      if (error && !state) {
        return h(
          "div",
          { className: "dpa-card" },
          h("h3", { className: "dpa-title" }, "密码登录"),
          h("p", { className: "dpa-error" }, error),
          h(
            "button",
            { type: "button", className: "dpa-btn", onClick: load },
            "重试",
          ),
        );
      }

      if (!state) {
        return h("div", { className: "dpa-card" }, h("p", { className: "dpa-desc" }, "加载中…"));
      }

      return h(
        "div",
        { className: "dpa-card" },
        h("h3", { className: "dpa-title" }, "密码登录"),
        h(
          "p",
          { className: "dpa-desc" },
          "在 DSH 自己的授权页里加一栏「账号密码」：用本机创建的账号登录后即以 owner 身份进入，不必再粘贴启动链接或完成设备配对。",
        ),

        state.secure === false
          ? h(
              "p",
              { className: "dpa-warn" },
              "当前是明文 HTTP：登录 cookie 可能在同网段被嗅探。建议用 dsh web --tls-cert/--tls-key 上 TLS，或仅在可信局域网内使用。",
            )
          : null,

        h(
          "div",
          { className: "dpa-row" },
          h(
            "div",
            null,
            h("div", { className: "dpa-row-label" }, "启用密码登录"),
            h("div", { className: "dpa-row-hint" }, "关闭后授权页不再显示账号密码栏；已签发的登录仍有效，可用「全部下线」清除"),
          ),
          h(Switch, {
            checked: state.enabled,
            disabled: busy === "settings",
            onChange: (value) => saveSetting({ enabled: value }),
          }),
        ),

        h(
          "div",
          { className: "dpa-row" },
          h(
            "div",
            null,
            h("div", { className: "dpa-row-label" }, "允许 Basic Auth"),
            h("div", { className: "dpa-row-hint" }, "给 curl / 脚本使用；浏览器用授权页里的账号密码栏"),
          ),
          h(Switch, {
            checked: state.allowBasicAuth,
            disabled: busy === "settings",
            onChange: (value) => saveSetting({ allowBasicAuth: value }),
          }),
        ),

        h("div", { className: "dpa-row-label" }, "账号"),
        state.users.length === 0
          ? h("p", { className: "dpa-desc" }, "还没有账号，添加一个才能登录。")
          : h(
              "ul",
              { className: "dpa-users" },
              ...state.users.map((user) =>
                h(
                  "li",
                  { key: user.username, className: "dpa-user" },
                  h("span", { className: "dpa-user-name" }, user.username),
                  h("span", { className: "dpa-user-meta" }, user.createdAt.slice(0, 10)),
                  h("span", { className: "dpa-spacer" }),
                  editing === user.username
                    ? h(
                        React.Fragment,
                        null,
                        h("input", {
                          className: "dpa-input",
                          type: "password",
                          placeholder: "新密码（至少 8 位）",
                          value: editPassword,
                          onChange: (event) => setEditPassword(event.target.value),
                        }),
                        h(
                          "button",
                          {
                            type: "button",
                            className: "dpa-btn dpa-btn-primary",
                            disabled: busy === "user" || editPassword.length < 8,
                            onClick: () =>
                              run("user", () =>
                                callApi("/users", {
                                  method: "POST",
                                  body: JSON.stringify({ action: "passwd", username: user.username, password: editPassword }),
                                }),
                              ).then(() => {
                                setEditing("");
                                setEditPassword("");
                                setNotice(`已更新 ${user.username} 的密码`);
                              }),
                          },
                          "保存",
                        ),
                        h(
                          "button",
                          { type: "button", className: "dpa-btn", onClick: () => { setEditing(""); setEditPassword(""); } },
                          "取消",
                        ),
                      )
                    : h(
                        "button",
                        {
                          type: "button",
                          className: "dpa-btn",
                          disabled: !!busy,
                          onClick: () => { setEditing(user.username); setEditPassword(""); },
                        },
                        "改密码",
                      ),
                  h(
                    "button",
                    {
                      type: "button",
                      className: "dpa-btn dpa-btn-danger",
                      disabled: !!busy,
                      onClick: () =>
                        run("user", () =>
                          callApi("/users", {
                            method: "POST",
                            body: JSON.stringify({ action: "remove", username: user.username }),
                          }),
                        ).then(() => setNotice(`已删除 ${user.username}`)),
                    },
                    "删除",
                  ),
                ),
              ),
            ),

        h(
          "div",
          { className: "dpa-form" },
          h("input", {
            className: "dpa-input",
            placeholder: "新用户名",
            value: newUser,
            onChange: (event) => setNewUser(event.target.value),
          }),
          h("input", {
            className: "dpa-input",
            type: "password",
            placeholder: "密码（至少 8 位）",
            value: newPassword,
            onChange: (event) => setNewPassword(event.target.value),
          }),
          h(
            "button",
            {
              type: "button",
              className: "dpa-btn dpa-btn-primary",
              disabled: busy === "user" || !newUser.trim() || newPassword.length < 8,
              onClick: () =>
                run("user", () =>
                  callApi("/users", {
                    method: "POST",
                    body: JSON.stringify({ action: "add", username: newUser.trim(), password: newPassword }),
                  }),
                ).then(() => {
                  setNotice(`已添加 ${newUser.trim()}`);
                  setNewUser("");
                  setNewPassword("");
                }),
            },
            "添加账号",
          ),
        ),

        h("div", { className: "dpa-section" }, "登录策略"),
        h(
          "div",
          { className: "dpa-field" },
          h("span", { className: "dpa-field-label" }, "登录有效期"),
          h("input", {
            className: "dpa-input dpa-input-num",
            type: "number",
            min: 1,
            max: 365,
            value: tuning?.cookieMaxAgeDays ?? "",
            onChange: (event) => setTuning({ ...tuning, cookieMaxAgeDays: Number(event.target.value) }),
            onBlur: () => tuning && saveSetting({ cookieMaxAgeDays: tuning.cookieMaxAgeDays }),
          }),
          h("span", { className: "dpa-field-unit" }, "天"),
        ),
        h(
          "div",
          { className: "dpa-field" },
          h("span", { className: "dpa-field-label" }, "失败上限"),
          h("input", {
            className: "dpa-input dpa-input-num",
            type: "number",
            min: 1,
            max: 50,
            value: tuning?.maxFailures ?? "",
            onChange: (event) => setTuning({ ...tuning, maxFailures: Number(event.target.value) }),
            onBlur: () => tuning && saveSetting({ maxFailures: tuning.maxFailures }),
          }),
          h("span", { className: "dpa-field-unit" }, "次"),
        ),
        h(
          "div",
          { className: "dpa-field" },
          h("span", { className: "dpa-field-label" }, "锁定时长"),
          h("input", {
            className: "dpa-input dpa-input-num",
            type: "number",
            min: 1,
            max: 1440,
            value: tuning?.lockoutMinutes ?? "",
            onChange: (event) => setTuning({ ...tuning, lockoutMinutes: Number(event.target.value) }),
            onBlur: () => tuning && saveSetting({ lockoutMinutes: tuning.lockoutMinutes }),
          }),
          h("span", { className: "dpa-field-unit" }, "分钟"),
        ),

        h(
          "div",
          { className: "dpa-row" },
          h(
            "div",
            null,
            h("div", { className: "dpa-row-label" }, "注销全部登录"),
            h("div", { className: "dpa-row-hint" }, "让所有设备已签发的 cookie 立即失效（当前页面也需要重新登录）"),
          ),
          h(
            "button",
            {
              type: "button",
              className: "dpa-btn dpa-btn-danger",
              disabled: !!busy,
              onClick: () =>
                run("logout-all", () => callApi("/logout-all", { method: "POST" })).then(() =>
                  setNotice("已注销全部登录"),
                ),
            },
            "全部下线",
          ),
        ),

        h("div", { className: "dpa-section" }, "登录记录"),
        audit.length === 0
          ? h("p", { className: "dpa-desc" }, "还没有记录。")
          : h(
              "ul",
              { className: "dpa-audit" },
              ...audit.map((row, index) =>
                h(
                  "li",
                  { key: index, className: "dpa-audit-row" },
                  h("span", { className: "dpa-audit-at" }, String(row.at || "").slice(5, 16).replace("T", " ")),
                  h("span", { className: "dpa-audit-event" }, EVENT_TEXT[row.event] || row.event),
                  h("span", { className: "dpa-audit-user" }, row.username || "—"),
                  h("span", { className: "dpa-audit-ip" }, row.address || ""),
                ),
              ),
            ),

        error ? h("p", { className: "dpa-error" }, error) : null,
        notice ? h("p", { className: "dpa-ok" }, notice) : null,
        h("p", { className: "dpa-path" }, `配置：${state.configPath}（密码为 scrypt 哈希）`),
      );
    }

    const inject = ["slots"];

    function apply(ctx) {
      ensureStyle();
      ctx.slots.inject("settings.section", () =>
        ctx.slots.register(
          {
            name: "settings.section",
            id: "dsh-password-auth",
            order: 80,
            label: () => "密码登录",
            locale: NS,
          },
          Settings,
        ),
      );
    }

    return { apply, inject, name: NS };
  },
});
