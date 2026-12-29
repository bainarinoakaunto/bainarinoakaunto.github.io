/**
 * BAINARI SECURITY INTELLIGENCE
 * 日本向けサイバー脅威観測ダッシュボード API
 *
 * 重要:
 * - 表示する数値は「日本国内の観測網で観測された不審アクセス数」の年次指標です。
 * - 実際の攻撃成功件数・被害件数・日本を標的とした攻撃件数ではありません。
 * - 1日・1IPアドレス当たりの観測件数であり、総パケット数や被害件数とは異なります。
 * - 毎時の処理は公式情報源の到達確認です。公式統計そのものが毎時更新されるわけではありません。
 */

const JAPAN_METRICS = {
  title: '日本国内の不審なアクセス観測',
  metricName: '警察庁センサーが検知した不審なアクセス',
  unit: '件 / IPアドレス',
  observationPeriod: '令和元年～令和7年（年次）',
  latestYear: 2025,
  latestValue: 9606,
  series: [
    { year: 2019, label: 'R1', value: 4192 },
    { year: 2020, label: 'R2', value: 6506 },
    { year: 2021, label: 'R3', value: 7335 },
    { year: 2022, label: 'R4', value: 7708 },
    { year: 2023, label: 'R5', value: 9145 },
    { year: 2024, label: 'R6', value: 9520 },
    { year: 2025, label: 'R7', value: 9606 }
  ],
  sources: [
    {
      name: '警察庁「令和7年におけるサイバー空間をめぐる脅威の情勢」図表13',
      url: 'https://www.npa.go.jp/publications/statistics/cybersecurity/data/R7/R07_cyber_jousei.pdf',
      description: '警察庁設置センサーで検知した不審なアクセス（年次値）'
    }
  ],
  attribution: '出典：警察庁「令和7年におけるサイバー空間をめぐる脅威の情勢」図表13。公表数値をもとにBAINARIが独自にグラフ化。'
};

const PROP_LAST_CHECKED = 'JAPAN_METRICS_LAST_CHECKED';
const PROP_SOURCE_STATUS = 'JAPAN_METRICS_SOURCE_STATUS';

/**
 * 最初に1回だけ手動実行してください。
 * 毎時の確認トリガーを設定し、初回確認を実行します。
 */
function setupHourlyTrigger() {
  ScriptApp.getProjectTriggers().forEach(function(trigger) {
    if (trigger.getHandlerFunction() === 'refreshJapanMetrics') {
      ScriptApp.deleteTrigger(trigger);
    }
  });

  ScriptApp.newTrigger('refreshJapanMetrics')
    .timeBased()
    .everyHours(1)
    .create();

  refreshJapanMetrics();
}

/**
 * 公式情報源の公開ページに接続できるかを毎時確認します。
 * 統計値は公式発表の年次値を使用し、未発表の値を推測で増減させません。
 */
function refreshJapanMetrics() {
  var results = [];
  JAPAN_METRICS.sources.forEach(function(source) {
    try {
      var response = UrlFetchApp.fetch(source.url, {
        muteHttpExceptions: true,
        followRedirects: true
      });
      var status = response.getResponseCode();
      results.push({
        name: source.name,
        url: source.url,
        reachable: status >= 200 && status < 400,
        httpStatus: status
      });
    } catch (error) {
      results.push({
        name: source.name,
        url: source.url,
        reachable: false,
        error: String(error)
      });
    }
  });

  var props = PropertiesService.getScriptProperties();
  props.setProperty(PROP_LAST_CHECKED, new Date().toISOString());
  props.setProperty(PROP_SOURCE_STATUS, JSON.stringify(results));
  return getDashboardData();
}

/** ダッシュボード用データを返します。 */
function getDashboardData() {
  var props = PropertiesService.getScriptProperties();
  var rawStatus = props.getProperty(PROP_SOURCE_STATUS);
  var sourceStatus = [];
  try {
    sourceStatus = rawStatus ? JSON.parse(rawStatus) : [];
  } catch (error) {
    sourceStatus = [];
  }

  return {
    ok: true,
    project: 'BAINARI SECURITY INTELLIGENCE',
    generatedAt: new Date().toISOString(),
    lastCheckedAt: props.getProperty(PROP_LAST_CHECKED) || null,
    metric: JAPAN_METRICS,
    sourceStatus: sourceStatus,
    updatePolicy: '毎時、警察庁公式資料への接続状況を確認。統計値は公表済み年次値のみ反映。'
  };
}

/**
 * WebアプリのURLに ?api=1 を付けるとJSONを返します。
 * 通常アクセスでは同じフォルダの index.html を表示します。
 */
function doGet(e) {
  if (e && e.parameter && e.parameter.api === '1') {
    return ContentService
      .createTextOutput(JSON.stringify(getDashboardData()))
      .setMimeType(ContentService.MimeType.JSON);
  }

  return HtmlService.createHtmlOutputFromFile('index')
    .setTitle('BAINARI SECURITY INTELLIGENCE')
    .addMetaTag('viewport', 'width=device-width, initial-scale=1');
}
