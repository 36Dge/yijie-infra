<#ftl output_format="HTML" auto_esc=true>
<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>登录易界</title><link rel="stylesheet" href="${url.resourcesPath}/css/personal.css"><script defer src="${url.resourcesPath}/js/personal.js"></script></head>
<body><main><p class="brand">易界</p><h1>登录易界</h1><p class="sub">首次登录后将开通个人工作空间，获赠 30 积分。</p>
<form action="${url.loginAction}" method="post" data-lifetime="${lifetimeSeconds?c}">
<label for="phone">手机号</label><div class="phone"><span>+86</span><input id="phone" name="phone" type="tel" autocomplete="tel-national" inputmode="tel" maxlength="25" required value="${phone!''}"><button id="send" name="action" value="send" type="submit" formnovalidate aria-describedby="sms-status">获取验证码</button></div>
<p id="sms-status" class="notice" role="status" aria-live="polite" tabindex="-1">${notice!''}</p>
<p id="form-status" class="notice" role="status" aria-live="polite"></p>
<label for="code">短信验证码</label><input id="code" name="code" autocomplete="one-time-code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" placeholder="输入 6 位验证码" required>
<button class="primary" id="login" type="submit" name="action" value="login" data-issued="${issued?c}">登录</button></form>
<footer><button type="button" data-policy="用户协议">用户协议</button><button type="button" data-policy="隐私政策">隐私政策</button></footer>
<dialog id="policy"><h2></h2><p>内容待上线</p><form method="dialog"><button class="primary">关闭</button></form></dialog></main></body></html>
