const send = document.querySelector("#send");
const login = document.querySelector("#login");
const phone = document.querySelector("#phone");
const code = document.querySelector("#code");
const issuedPhone = login.dataset.issued === "true" ? phone.value : "";
const form = phone.form;
const notice = document.querySelector("#sms-status");
const formStatus = document.querySelector("#form-status");
const serverNotice = notice.textContent;
const expiresAt = Date.now() + 1000 * Number(form.dataset.lifetime);
function normalized(value) { return value.trim().replace(/[ -]/g,"").replace(/^\+86/,""); }
function sync() {
  if (form.getAttribute("aria-busy") === "true") return;
  const now = Date.now();
  const lifetime = expiresAt - now;
  if (lifetime <= 0) {
    send.disabled = login.disabled = true;
    send.textContent = "获取验证码";
    const expired = "本次登录已过期，请回到易界重新打开登录页。";
    if (formStatus.textContent !== expired) formStatus.textContent = expired;
    return;
  }
  send.disabled = !/^1[0-9]{10}$/.test(normalized(phone.value));
  login.disabled = !issuedPhone || normalized(issuedPhone)!==normalized(phone.value) || !/^[0-9]{6}$/.test(code.value);
}
form.addEventListener("submit", (event) => {
  if (form.getAttribute("aria-busy") === "true") {
    event.preventDefault();
    return;
  }
  form.setAttribute("aria-busy", "true");
  notice.textContent = event.submitter === send ? "正在请求验证码…" : "正在验证登录…";
});
code.addEventListener("keydown", (event) => {
  if (event.key === "Enter") {
    event.preventDefault();
    if (!login.disabled) form.requestSubmit(login);
  }
});
phone.addEventListener("input",sync);
code.addEventListener("input",sync);
sync();setInterval(sync,1000);
if (notice.textContent) notice.focus();
window.addEventListener("pageshow", event => {
  form.removeAttribute("aria-busy");
  if (event.persisted) notice.textContent = serverNotice;
  sync();
});
for(const button of document.querySelectorAll("[data-policy]")) button.addEventListener("click",()=>{
  const dialog=document.querySelector("#policy");dialog.querySelector("h2").textContent=button.dataset.policy;dialog.showModal();
});
