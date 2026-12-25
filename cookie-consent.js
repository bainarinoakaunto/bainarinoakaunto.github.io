/* Cookie notice and consent controller.
 * GA4 is loaded only after explicit acceptance.
 * Set GA_MEASUREMENT_ID after the administrator provides the real G- ID.
 */
(function () {
  'use strict';
  var GA_MEASUREMENT_ID = '';
  var STORAGE_KEY = 'siteCookieConsentV1';
  var POLICY_URL = 'https://bainarinoakaunto.github.io/privacy.html';

  function readChoice() {
    try { return localStorage.getItem(STORAGE_KEY) || ''; }
    catch (e) { return ''; }
  }
  function saveChoice(value) {
    try { localStorage.setItem(STORAGE_KEY, value); } catch (e) {}
  }
  function loadAnalytics() {
    if (!/^G-[A-Z0-9]+$/.test(GA_MEASUREMENT_ID)) return;
    if (window.__siteGA4Loaded) return;
    window.__siteGA4Loaded = true;
    window.dataLayer = window.dataLayer || [];
    function gtag(){window.dataLayer.push(arguments);}
    window.gtag = gtag;
    gtag('js', new Date());
    gtag('config', GA_MEASUREMENT_ID, { anonymize_ip: true });
    var s = document.createElement('script');
    s.async = true;
    s.src = 'https://www.googletagmanager.com/gtag/js?id=' + encodeURIComponent(GA_MEASUREMENT_ID);
    document.head.appendChild(s);
  }
  function removeBanner() {
    var old = document.getElementById('site-cookie-banner');
    if (old && old.parentNode) old.parentNode.removeChild(old);
  }
  function openSettings() {
    removeBanner();
    var old = document.getElementById('site-cookie-settings');
    if (old) old.parentNode.removeChild(old);
    var panel = document.createElement('section');
    panel.id = 'site-cookie-settings';
    panel.setAttribute('role', 'dialog');
    panel.setAttribute('aria-label', 'Cookie設定');
    panel.innerHTML =
      '<div class="site-cookie-inner"><strong>Cookie設定</strong>' +
      '<p>アクセス解析Cookieの利用を選択できます。詳しくは<a href="' + POLICY_URL + '" target="_blank" rel="noopener">プライバシーポリシー</a>をご確認ください。</p>' +
      '<div class="site-cookie-actions"><button type="button" data-choice="accepted">同意する</button><button type="button" data-choice="rejected">拒否する</button><button type="button" data-choice="close">閉じる</button></div></div>';
    document.body.appendChild(panel);
    panel.addEventListener('click', function (e) {
      var choice = e.target && e.target.getAttribute('data-choice');
      if (choice === 'accepted' || choice === 'rejected') {
        saveChoice(choice);
        if (choice === 'accepted') loadAnalytics();
        panel.parentNode.removeChild(panel);
        addSettingsButton();
      } else if (choice === 'close') {
        panel.parentNode.removeChild(panel);
        addSettingsButton();
      }
    });
  }
  function addSettingsButton() {
    if (document.getElementById('site-cookie-settings-button')) return;
    var b = document.createElement('button');
    b.id = 'site-cookie-settings-button';
    b.type = 'button';
    b.textContent = 'Cookie設定';
    b.addEventListener('click', openSettings);
    document.body.appendChild(b);
  }
  function showBanner() {
    if (document.getElementById('site-cookie-banner')) return;
    var box = document.createElement('aside');
    box.id = 'site-cookie-banner';
    box.setAttribute('role', 'dialog');
    box.setAttribute('aria-label', 'Cookie使用のお知らせ');
    box.innerHTML =
      '<div class="site-cookie-inner"><strong>Cookieを使用しています</strong>' +
      '<p>このサイトでは、サイトの機能や外部コンテンツの表示、アクセス解析のためにCookie等を使用する場合があります。アクセス解析Cookieは、同意した場合にのみ有効になります。</p>' +
      '<a href="' + POLICY_URL + '" target="_blank" rel="noopener">プライバシーポリシー</a>' +
      '<div class="site-cookie-actions"><button type="button" data-choice="accepted">同意する</button><button type="button" data-choice="rejected">拒否する</button></div></div>';
    document.body.appendChild(box);
    box.addEventListener('click', function (e) {
      var choice = e.target && e.target.getAttribute('data-choice');
      if (choice !== 'accepted' && choice !== 'rejected') return;
      saveChoice(choice);
      removeBanner();
      if (choice === 'accepted') loadAnalytics();
      addSettingsButton();
    });
  }
  function installStyles() {
    if (document.getElementById('site-cookie-styles')) return;
    var style = document.createElement('style');
    style.id = 'site-cookie-styles';
    style.textContent =
      '#site-cookie-banner,#site-cookie-settings-button,#site-cookie-settings{font-family:Arial,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;box-sizing:border-box}' +
      '#site-cookie-banner,#site-cookie-settings-button,#site-cookie-settings{display:none!important}' +
      '#site-cookie-banner{position:fixed;left:16px;bottom:16px;width:min(420px,calc(100vw - 32px));z-index:2147483000;background:#fff;color:#263331;border:1px solid #cbd8d3;border-radius:12px;box-shadow:0 5px 24px rgba(0,0,0,.22);padding:16px;text-align:left}' +
      '.site-cookie-inner strong{display:block;font-size:15px;margin-bottom:7px;color:#174f49}' +
      '.site-cookie-inner p{font-size:12px;line-height:1.65;margin:0 0 8px}' +
      '.site-cookie-inner a{font-size:12px;color:#006f68;text-decoration:underline}' +
      '.site-cookie-actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}' +
      '.site-cookie-actions button{border:0;border-radius:7px;padding:9px 14px;font-size:12px;font-weight:700;cursor:pointer;background:#006f68;color:#fff}' +
      '.site-cookie-actions button[data-choice="rejected"],.site-cookie-actions button[data-choice="close"]{background:#edf2f0;color:#263331;border:1px solid #cbd8d3}' +
      '#site-cookie-settings-button{position:fixed;left:16px;bottom:16px;z-index:2147482999;border:1px solid #cbd8d3;border-radius:18px;background:#fff;color:#174f49;padding:7px 12px;font-size:11px;box-shadow:0 2px 9px rgba(0,0,0,.15);cursor:pointer}' +
      '#site-cookie-settings{position:fixed;left:16px;bottom:16px;width:min(420px,calc(100vw - 32px));z-index:2147483000;background:#fff;color:#263331;border:1px solid #cbd8d3;border-radius:12px;box-shadow:0 5px 24px rgba(0,0,0,.22);padding:16px}' +
      '@media(max-width:480px){#site-cookie-banner,#site-cookie-settings{left:10px;bottom:10px;width:calc(100vw - 20px);padding:13px}.site-cookie-actions button{flex:1}}';
    document.head.appendChild(style);
  }
  function start() {
    installStyles();
    var choice = readChoice();
    if (choice === 'accepted') { loadAnalytics(); addSettingsButton(); }
    else if (choice === 'rejected') { addSettingsButton(); }
    else showBanner();
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start, { once: true });
  else start();
})();