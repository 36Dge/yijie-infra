const send = document.querySelector("#send");
const login = document.querySelector("#login");
const phone = document.querySelector("#phone");
const code = document.querySelector("#code");
const agreement = document.querySelector("#agreement");
const form = phone.form;
const notice = document.querySelector("#sms-status");
const formStatus = document.querySelector("#form-status");
const serverNotice = notice.textContent;
const expiresAt = Date.now() + 1000 * Number(form.dataset.lifetime);
const issuedPhone = login.dataset.issued === "true" ? normalized(phone.value) : "";

function normalized(value) {
  return value.trim().replace(/[ -]/g, "").replace(/^\+86/, "");
}

function sync() {
  if (form.getAttribute("aria-busy") === "true") return;
  const number = normalized(phone.value);
  const issued = !!issuedPhone && issuedPhone === number;
  const expired = Date.now() >= expiresAt;
  send.textContent = issued ? "重新获取" : "获取验证码";
  send.disabled = expired || !/^1[0-9]{10}$/.test(number);
  login.disabled = expired || !issued || !/^[0-9]{6}$/.test(code.value) || !agreement.checked;
  if (expired) {
    const message = "本次登录已过期，请回到易界重新发起登录。";
    if (formStatus.textContent !== message) formStatus.textContent = message;
  }
}

form.addEventListener("submit", (event) => {
  sync();
  const sending = event.submitter === send;
  if (form.getAttribute("aria-busy") === "true" || (sending ? send.disabled : login.disabled)) {
    event.preventDefault();
    return;
  }
  form.setAttribute("aria-busy", "true");
  notice.textContent = sending ? "正在请求验证码…" : "正在验证登录…";
});
form.addEventListener("keydown", (event) => {
  if (event.key !== "Enter" || (event.target !== code && event.target !== phone)) return;
  event.preventDefault();
  sync();
  if (event.target === code) {
    if (!login.disabled) form.requestSubmit(login);
  } else if (issuedPhone && issuedPhone === normalized(phone.value)) {
    code.focus();
  } else if (!send.disabled) {
    form.requestSubmit(send);
  }
});
form.addEventListener("input", sync);
agreement.addEventListener("change", sync);
sync();
setInterval(sync, 1000);
if (serverNotice) (issuedPhone ? code : notice).focus();
window.addEventListener("pageshow", event => {
  form.removeAttribute("aria-busy");
  if (event.persisted) notice.textContent = serverNotice;
  sync();
});
