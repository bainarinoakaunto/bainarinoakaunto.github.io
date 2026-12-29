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
  title: '日本国内のサイバー脅威観測',
  metricName: '不審なアクセス観測件数',
  unit: '件 / 日・IPアドレス',
  observationPeriod: '2019～2025年（年次）',
  latestYear: 2025,
  latestValue: 6862.1,
  series: [
    { year: 2019, label: '2019', value: 3374 },
    { year: 2020, label: '2020', value: 5054 },
    { year: 2021, label: '2021', value: 4788 },
    { year: 2022, label: '2022', value: 5022 },
    { year: 2023, label: '2023', value: 6192 },
    { year: 2024, label: '2024', value: 6634 },
    { year: 2025, label: '2025', value: 6862.1 }
  ],
  sources: [
    {
      name: '警察庁「令和7年におけるサイバー空間をめぐる脅威の情勢」図表14',
      url: 'https://www.npa.go.jp/publications/statistics/cybersecurity/data/R7/R07_cyber_jousei.pdf',
      description: 'NICTが検知した不審なアクセス観測件数（1日・1IPアドレス当たり）'
    },
    {
      name: 'NICTER観測レポート',
      url: 'https://www.nicter.jp/report',
      description: 'ダークネット等で観測したサイバー攻撃関連通信の年次レポート'
    }
  ]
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
    updatePolicy: '毎時、公式情報源への接続状況を確認。統計値は情報源が公表した年次値のみ反映。'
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
