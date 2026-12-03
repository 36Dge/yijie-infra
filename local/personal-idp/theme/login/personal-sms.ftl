<#ftl output_format="HTML" auto_esc=true>
<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>手机验证码登录 · 易界 AI</title>
  <link rel="stylesheet" href="${url.resourcesPath}/css/personal.css?v=cd06ae31fe">
  <script defer src="${url.resourcesPath}/js/personal.js?v=ab8ef58fc9"></script>
</head>
<body>
  <main class="login-card" aria-labelledby="login-title">
    <header class="heading">
      <h1 id="login-title">手机验证码登录</h1>
      <p>首次登录将开通个人工作空间，获赠 <strong>30 积分</strong>。</p>
    </header>
    <form id="sms-form" action="${url.loginAction}" method="post" data-lifetime="${lifetimeSeconds?c}">
      <div class="field">
        <span class="prefix" aria-hidden="true">+86</span>
        <label class="sr-only" for="phone">中国大陆手机号（+86）</label>
        <input id="phone" name="phone" type="tel" autocomplete="tel-national" inputmode="tel" maxlength="25"
               required placeholder="请输入手机号" value="${phone!''}" aria-describedby="sms-status">
      </div>
      <div class="field">
        <label class="sr-only" for="code">六位短信验证码</label>
        <input id="code" name="code" autocomplete="one-time-code" inputmode="numeric" pattern="[0-9]{6}"
               maxlength="6" required placeholder="请输入验证码" aria-describedby="sms-status">
        <button id="send" name="action" value="send" type="submit" formnovalidate aria-describedby="sms-status"
                data-resend-remaining="${resendRemaining?c}"<#if resendRemaining gt 0> disabled</#if>><#if resendRemaining gt 0>重新获取（${resendRemaining?c}s）<#elseif issued>重新获取<#else>获取验证码</#if></button>
      </div>
      <p id="sms-status" class="notice" role="status" tabindex="-1">${notice!''}</p>
      <p id="form-status" class="notice" role="status"></p>
      <button class="primary" id="login" type="submit" name="action" value="login" data-issued="${issued?c}">登录</button>
      <div class="agreement">
        <input id="agreement" name="agreement" type="checkbox" value="yes" aria-labelledby="agreement-text" required <#if agreed!false>checked</#if>>
        <div id="agreement-text">
          <label for="agreement">我已阅读并同意</label>
          <span class="policy-name">用户服务协议</span> 和 <span class="policy-name">隐私政策</span>
        </div>
      </div>
    </form>
  </main>
</body>
</html>
