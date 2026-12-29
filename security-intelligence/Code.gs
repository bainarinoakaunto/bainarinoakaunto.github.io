/**
 * BAINARI SECURITY INTELLIGENCE
 * 防御目的の公開脆弱性情報ダッシュボード
 *
 * データ源:
 * - NVD CVE API 2.0（直近30日間に更新されたCVE）
 * - CISA Known Exploited Vulnerabilities Catalog（KEV）
 * - 警察庁公表の年次観測値（本ファイル内の出典付き固定データ）
 *
 * 初期設定: setupHourlyTrigger() を1回手動実行してください。
 * 以降は1時間ごとに公開情報を取得してGoogle Drive上のJSONを更新します。
 * APIキー不要。NVD側の制限・障害時は前回データを維持します。
 */

const SI_CONFIG = {
  nvdBase: 'https://services.nvd.nist.gov/rest/json/cves/2.0',
  kevUrl: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
  lookbackDays: 30,
  pageSize: 2000,
  maxPages: 2,
  dataFileName: 'bainari-security-intelligence-data.json',
  triggerHandler: 'refreshSecurityIntelligence'
};

const JAPAN_METRICS = {
  title: '日本国内の不審なアクセス観測',
  unit: '件 / IPアドレス',
  latestYear: 2025,
  latestValue: 9606,
  series: [
    {year:2019,label:'R1',value:4192},{year:2020,label:'R2',value:6506},
    {year:2021,label:'R3',value:7335},{year:2022,label:'R4',value:7708},
    {year:2023,label:'R5',value:9145},{year:2024,label:'R6',value:9520},
    {year:2025,label:'R7',value:9606}
  ],
  source: '警察庁「令和7年におけるサイバー空間をめぐる脅威の情勢」図表13',
  url: 'https://www.npa.go.jp/publications/statistics/cybersecurity/data/R7/R07_cyber_jousei.pdf'
};

/**
 * 初期セットアップ（最初に1回だけ手動実行）
 * - 保存用JSONファイルをGoogle Driveに自動作成／再利用
 * - 保存先ファイルIDをスクリプトプロパティに登録
 * - 既存の同じ更新トリガーを整理して、1時間ごとのトリガーを1つ作成
 * - 初回データ取得を実行
 *
 * 何度実行しても、保存ファイルやトリガーが重複しないようにします。
 */
function setupHourlyTrigger() {
  var setup = ensureStorageFile_();

  var existing = ScriptApp.getProjectTriggers();
  existing.forEach(function(t) {
    if (t.getHandlerFunction() === SI_CONFIG.triggerHandler) {
      ScriptApp.deleteTrigger(t);
    }
  });

  ScriptApp.newTrigger(SI_CONFIG.triggerHandler)
    .timeBased()
    .everyHours(1)
    .create();

  var result = refreshSecurityIntelligence();
  Logger.log('BAINARI SECURITY INTELLIGENCE セットアップ完了');
  Logger.log('保存ファイル: ' + setup.getName());
  Logger.log('時間トリガー: 1時間ごと');
  Logger.log('NVD取得: ' + (result.nvd && result.nvd.ok ? '成功' : '未完了'));
  Logger.log('CISA KEV取得: ' + (result.kev && result.kev.ok ? '成功' : '未完了'));
  Logger.log('注意: HTMLファイル「index」の作成とウェブアプリのデプロイは、Apps Scriptの画面で別途必要です。');
  return {
    success: true,
    storageFileCreatedOrFound: true,
    triggerInstalled: true,
    initialFetch: {
      nvd: !!(result.nvd && result.nvd.ok),
      kev: !!(result.kev && result.kev.ok)
    },
    message: '保存ファイルと1時間ごとの更新トリガーを準備しました。'
  };
}

/**
 * 保存先ファイルがなければGoogle Driveに自動作成します。
 */
function ensureStorageFile_() {
  var props = PropertiesService.getScriptProperties();
  var id = props.getProperty('SI_DATA_FILE_ID');

  if (id) {
    try {
      var saved = DriveApp.getFileById(id);
      if (!saved.isTrashed()) return saved;
    } catch (e) {
      // 登録済みIDが無効な場合はファイル名で再検索します。
    }
  }

  var files = DriveApp.getFilesByName(SI_CONFIG.dataFileName);
  while (files.hasNext()) {
    var candidate = files.next();
    if (!candidate.isTrashed()) {
      props.setProperty('SI_DATA_FILE_ID', candidate.getId());
      return candidate;
    }
  }

  var initial = {
    ok: true,
    project: 'BAINARI SECURITY INTELLIGENCE',
    generatedAt: null,
    lastSuccessfulUpdate: null,
    updateWindowDays: SI_CONFIG.lookbackDays,
    nvd: {ok:false, fetched:0, message:'初回取得待ち'},
    kev: {ok:false, total:0, message:'初回取得待ち'},
    vulnerabilities: [],
    japanMetric: JAPAN_METRICS,
    setupRequired: true,
    notice: '初期ファイルを作成しました。初回データ取得中、または取得待ちです。'
  };
  var file = DriveApp.createFile(
    SI_CONFIG.dataFileName,
    JSON.stringify(initial),
    MimeType.PLAIN_TEXT
  );
  props.setProperty('SI_DATA_FILE_ID', file.getId());
  return file;
}

function refreshSecurityIntelligence() {
  var now = new Date();
  var nvd = fetchRecentNvd_(now);
  var kev = fetchKev_();
  var previous = readStoredData_();
  var records = {};

  (previous && previous.vulnerabilities ? previous.vulnerabilities : []).forEach(function(v) {
    records[v.id] = v;
  });
  nvd.items.forEach(function(v) { records[v.id] = v; });

  var kevMap = {};
  kev.items.forEach(function(k) { kevMap[k.cveID] = k; });
  Object.keys(records).forEach(function(id) {
    if (kevMap[id]) {
      records[id].knownExploited = true;
      records[id].kevDateAdded = kevMap[id].dateAdded || '';
      records[id].kevDueDate = kevMap[id].dueDate || '';
      records[id].kevRansomware = kevMap[id].knownRansomwareCampaignUse || 'Unknown';
    }
  });

  var list = Object.keys(records).map(function(id) { return records[id]; });
  list.sort(function(a,b) {
    if (!!a.knownExploited !== !!b.knownExploited) return a.knownExploited ? -1 : 1;
    return String(b.lastModified || '').localeCompare(String(a.lastModified || ''));
  });
  list = list.slice(0, 2500);

  var payload = {
    ok: true,
    project: 'BAINARI SECURITY INTELLIGENCE',
    generatedAt: now.toISOString(),
    lastSuccessfulUpdate: now.toISOString(),
    updateWindowDays: SI_CONFIG.lookbackDays,
    nvd: {ok:nvd.ok, fetched:nvd.items.length, message:nvd.message || ''},
    kev: {ok:kev.ok, total:kev.items.length, message:kev.message || ''},
    vulnerabilities: list,
    japanMetric: JAPAN_METRICS,
    notice: '公開情報の整理であり、実環境への影響・侵害・悪用の有無を判定するものではありません。'
  };

  // 片方の情報源が失敗した場合も、成功した情報源のデータと前回データを保存。
  if (!nvd.ok && !kev.ok && previous) {
    previous.lastAttemptAt = now.toISOString();
    previous.updateError = 'NVDとCISA KEVの両方から取得できませんでした。前回データを保持しています。';
    writeStoredData_(previous);
    return previous;
  }
  writeStoredData_(payload);
  return payload;
}

function fetchRecentNvd_(now) {
  var end = now;
  var start = new Date(now.getTime() - SI_CONFIG.lookbackDays * 86400000);
  var items = [];
  try {
    for (var page = 0; page < SI_CONFIG.maxPages; page++) {
      var params = [
        'lastModStartDate=' + encodeURIComponent(start.toISOString()),
        'lastModEndDate=' + encodeURIComponent(end.toISOString()),
        'resultsPerPage=' + SI_CONFIG.pageSize,
        'startIndex=' + (page * SI_CONFIG.pageSize)
      ].join('&');
      var response = UrlFetchApp.fetch(SI_CONFIG.nvdBase + '?' + params, {
        muteHttpExceptions:true, followRedirects:true, headers:{'User-Agent':'BAINARI-Security-Intelligence/1.0'}
      });
      if (response.getResponseCode() !== 200) throw new Error('NVD HTTP ' + response.getResponseCode());
      var body = JSON.parse(response.getContentText());
      (body.vulnerabilities || []).forEach(function(row) {
        var c = row.cve || {};
        var desc = '';
        (c.descriptions || []).some(function(d) {
          if (d.lang === 'en' || d.lang === 'ja') { desc = d.value; return true; }
          return false;
        });
        var metrics = c.metrics || {};
        var cvss = null, severity = '不明';
        var metricList = metrics.cvssMetricV40 || metrics.cvssMetricV31 || metrics.cvssMetricV30 || metrics.cvssMetricV2 || [];
        if (metricList.length) {
          var data = metricList[0].cvssData || {};
          cvss = data.baseScore;
          severity = data.baseSeverity || severity;
        }
        var cpes = [];
        (c.configurations || []).forEach(function(conf) {
          (conf.nodes || []).forEach(function(node) {
            (node.cpeMatch || []).forEach(function(match) {
              if (match.criteria) cpes.push(match.criteria);
            });
          });
        });
        var category = classifyCategory_(cpes.join(' ') + ' ' + desc);
        items.push({
          id:c.id || '', description:desc || '説明はNVDを確認してください。',
          published:c.published || '', lastModified:c.lastModified || '',
          cvss:cvss, severity:String(severity).toUpperCase(),
          category:category, products:cpes.slice(0,8),
          url:'https://nvd.nist.gov/vuln/detail/' + encodeURIComponent(c.id || ''),
          knownExploited:false, source:'NVD'
        });
      });
      if (items.length >= Number(body.totalResults || 0) || !body.vulnerabilities || !body.vulnerabilities.length) break;
      Utilities.sleep(700);
    }
    return {ok:true,items:items};
  } catch (e) {
    return {ok:false,items:items,message:String(e)};
  }
}

function fetchKev_() {
  try {
    var response = UrlFetchApp.fetch(SI_CONFIG.kevUrl, {muteHttpExceptions:true,followRedirects:true});
    if (response.getResponseCode() !== 200) throw new Error('CISA KEV HTTP ' + response.getResponseCode());
    var json = JSON.parse(response.getContentText());
    return {ok:true,items:json.vulnerabilities || []};
  } catch (e) {
    return {ok:false,items:[],message:String(e)};
  }
}

function classifyCategory_(text) {
  var s = String(text || '').toLowerCase();
  if (/android|ios|iphone|ipad|mobile/.test(s)) return 'モバイル';
  if (/windows|microsoft windows/.test(s)) return 'Windows';
  if (/linux|ubuntu|debian|red hat|rhel|centos|fedora|suse/.test(s)) return 'Linux';
  if (/macos|mac os|osx|apple/.test(s)) return 'macOS / Apple';
  if (/router|switch|firewall|vpn|network appliance|cisco|fortinet|palo alto/.test(s)) return 'ネットワーク機器';
  if (/chrome|firefox|safari|edge|browser/.test(s)) return 'ブラウザー';
  if (/wordpress|drupal|joomla|apache http server|nginx|tomcat/.test(s)) return 'Web・サーバー';
  if (/docker|kubernetes|container/.test(s)) return 'クラウド・コンテナ';
  return 'その他・未分類';
}

function readStoredData_() {
  try {
    var file = ensureStorageFile_();
    return JSON.parse(file.getBlob().getDataAsString('UTF-8'));
  } catch (e) {
    Logger.log('保存データの読み込みに失敗: ' + e);
    return null;
  }
}

function writeStoredData_(data) {
  var content = JSON.stringify(data);
  var file = ensureStorageFile_();
  file.setContent(content);
}

function getDashboardData() {
  return readStoredData_() || {
    ok:true, generatedAt:null, lastSuccessfulUpdate:null, vulnerabilities:[],
    japanMetric:JAPAN_METRICS,
    setupRequired:true,
    notice:'初回データ取得前です。Apps ScriptでsetupHourlyTrigger()を実行してください。'
  };
}

function doGet(e) {
  var p = e && e.parameter ? e.parameter : {};
  if (p.api === '1') {
    var data = getDashboardData();
    var callback = String(p.callback || '');
    var output = callback && /^[A-Za-z_$][0-9A-Za-z_$\.]{0,80}$/.test(callback)
      ? callback + '(' + JSON.stringify(data).replace(/</g,'\\u003c') + ');'
      : JSON.stringify(data);
    return ContentService.createTextOutput(output).setMimeType(
      callback ? ContentService.MimeType.JAVASCRIPT : ContentService.MimeType.JSON
    );
  }
  return HtmlService.createHtmlOutputFromFile('index')
    .setTitle('BAINARI SECURITY INTELLIGENCE')
    .addMetaTag('viewport','width=device-width, initial-scale=1');
}
