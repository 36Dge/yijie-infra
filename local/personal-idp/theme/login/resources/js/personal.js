const send = document.querySelector("#send");
const login = document.querySelector("#login");
const phone = document.querySelector("#phone");
const code = document.querySelector("#code");
const issuedPhone = login.dataset.issued === "true" ? phone.value : "";
const deadline = Date.now() + 1000 * Number(send.dataset.wait);
function normalized(value) { return value.trim().replace(/[ -]/g,"").replace(/^\+86/,""); }
function sync() {
  const remaining = Math.max(0,Math.ceil((deadline-Date.now())/1000));
  send.textContent = remaining ? remaining+" 秒后重发" : "获取验证码";
  send.disabled = remaining > 0 || !/^1[0-9]{10}$/.test(normalized(phone.value));
  login.disabled = !issuedPhone || normalized(issuedPhone)!==normalized(phone.value) || !/^[0-9]{6}$/.test(code.value);
}
const form = phone.form;
form.addEventListener("submit", (event) => {
  if (form.getAttribute("aria-busy") === "true") {
    event.preventDefault();
    return;
  }
  form.setAttribute("aria-busy", "true");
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
for(const button of document.querySelectorAll("[data-policy]")) button.addEventListener("click",()=>{
  const dialog=document.querySelector("#policy");dialog.querySelector("h2").textContent=button.dataset.policy;dialog.showModal();
});
