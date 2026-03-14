import org.jfree.chart.ChartFactory;                              // JFreeChart：圖表產生器
import org.jfree.chart.ChartPanel;                               // JFreeChart：圖表面板
import org.jfree.chart.JFreeChart;                               // JFreeChart：主圖表類
import org.jfree.chart.axis.NumberAxis;                          // JFreeChart：數值軸（Y 軸）
import org.jfree.chart.plot.PlotOrientation;                     // JFreeChart：圖表方向
import org.jfree.data.category.DefaultCategoryDataset;           // JFreeChart：類別資料集
import org.jfree.chart.renderer.category.BarRenderer;            // JFreeChart：長條圖 renderer
import org.jfree.chart.labels.ItemLabelPosition;                 // JFreeChart：數值標籤位置
import org.jfree.chart.labels.StandardCategoryItemLabelGenerator;// JFreeChart：數值標籤格式
import org.jfree.chart.labels.ItemLabelAnchor;                   // JFreeChart：標籤錨點
import org.jfree.ui.TextAnchor;                                  // JFreeChart 1.0.x：文字錨點

import javax.swing.*;                                            // Swing：GUI 元件
import java.awt.BorderLayout;                                    // AWT：版面配置 BorderLayout
import java.awt.Color;                                           // AWT：顏色
import java.awt.Desktop;                                         // AWT：開啟檔案用
import java.awt.Dimension;                                       // AWT：尺寸
import java.awt.Font;                                            // AWT：字型

import java.io.BufferedWriter;                                   // IO：緩衝寫入
import java.io.File;                                             // IO：檔案物件
import java.io.FileWriter;                                       // IO：檔案寫入器
import java.io.IOException;                                      // IO：例外

import java.text.SimpleDateFormat;                               // 工具：時間格式化

import java.util.ArrayList;                                      // 集合：ArrayList
import java.util.Arrays;                                         // 集合：陣列工具
import java.util.Date;                                           // 工具：日期
import java.util.List;                                           // 集合：List 介面
// ===================================================================== //

public class ScannerMain {

    // -----------------------------  全域欄位  ----------------------------- //
    static int scannedCount = 0;                                  // 掃描檔案總數
    static int virusCount   = 0;                                  // 偵測病毒檔案總數
    static int skippedCount = 0;                                  // 略過檔案總數
    static int cloudCheckedCount = 0;                             // 送去雲端檢查數量
    static int cloudVirusCount   = 0;                             // 雲端確認惡意數量

    static List<String> virusReportLines = new ArrayList<>();     // 病毒紀錄
    static long startTimeMillis = 0;                              // 掃描起始時間
    // -------------------------------------------------------------------- //

    public static void main(String[] args) {
        try {
            UIManager.setLookAndFeel(new com.formdev.flatlaf.FlatLightLaf());
        } catch (Exception ex) {
            System.err.println("無法套用 FlatLaf 主題！");
        }

        final boolean[] isQuickMode = new boolean[1];

        String[] options = {"快速掃描（建議）", "完整掃描（較慢）"};
        int mode = JOptionPane.showOptionDialog(
                null, "請選擇掃描模式：", "掃描模式選擇",
                JOptionPane.DEFAULT_OPTION,
                JOptionPane.PLAIN_MESSAGE, null, options, options[0]);

        if (mode == JOptionPane.CLOSED_OPTION) System.exit(0);
        isQuickMode[0] = (mode == 0);

        JFileChooser chooser = new JFileChooser();
        chooser.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
        int result = chooser.showOpenDialog(null);

        if (result == JFileChooser.APPROVE_OPTION) {
            File selectedDir = chooser.getSelectedFile();
            VirusDatabase db = new VirusDatabase();

            JDialog loadingDialog = showLoadingDialog();
            Thread loadingThread = new Thread(() -> loadingDialog.setVisible(true));
            loadingThread.start();

            new Thread(() -> {
                try {
                    startTimeMillis = System.currentTimeMillis();
                    scanFolder(selectedDir, db, isQuickMode[0]);   // 含雲端二次確認
                    long duration = (System.currentTimeMillis() - startTimeMillis) / 1000;

                    JFreeChart chart = createChart(scannedCount, virusCount, skippedCount, duration);
                    String reportText = generateReportAndSave();
                    showReportAndChart(reportText, chart);
                } finally {
                    loadingDialog.dispose();
                }
            }).start();

        } else {
            System.exit(0);
        }
    }

    // ==============================  掃描核心（含雲端二次確認）  ============================== //
    public static void scanFolder(File folder, VirusDatabase db, boolean isQuickMode) {
        String[] riskyExtensions = {
                ".exe", ".dll", ".bat", ".vbs", ".js", ".jar",
                ".msi", ".scr", ".com", ".lnk",
                ".zip", ".rar", ".7z"
        };
        String[] skipExtensions = {
                ".mp4", ".mp3", ".iso", ".jpg", ".png", ".tmp", ".log"
        };
        String[] excludedFolders = {
                "windowsapps", "system volume information", "$recycle.bin", "inetcache",
                "google\\chrome\\user data\\default\\cache"
        };
        long maxSizeBytes = 100L * 1024 * 1024;

        String path = folder.getAbsolutePath().toLowerCase();
        for (String skipPath : excludedFolders) {
            if (path.contains(skipPath)) return;
        }

        File[] files = folder.listFiles();
        if (files == null) return;

        for (File file : files) {
            try {
                if (file.isFile()) {
                    String fileName = file.getName().toLowerCase();

                    if (Arrays.stream(skipExtensions).anyMatch(ext -> fileName.endsWith(ext))) {
                        skippedCount++;
                        continue;
                    }
                    if (isQuickMode && Arrays.stream(riskyExtensions).noneMatch(ext -> fileName.endsWith(ext))) {
                        skippedCount++;
                        continue;
                    }
                    if (file.length() > maxSizeBytes) {
                        skippedCount++;
                        continue;
                        
                    }

                    String hash = HashUtil.getSHA256(file.getAbsolutePath());

                    boolean localHit = db.isVirus(hash);
                    if (localHit) {
                        virusCount++;
                        virusReportLines.add("檔案路徑：" + file.getAbsolutePath());
                        virusReportLines.add("SHA-256：" + hash + "（本地命中）\n");
                    } else {
                        // 雲端二次確認
                        CloudVirusChecker.Verdict v = CloudVirusChecker.queryWithCache(hash);
                        cloudCheckedCount++; // 統計送去雲端的數量

                        if (v.malicious) {
                            virusCount++;
                            cloudVirusCount++; // 統計雲端確認惡意數
                            virusReportLines.add("檔案路徑：" + file.getAbsolutePath());
                            virusReportLines.add("SHA-256：" + hash
                                    + "（雲端命中 / engines=" + v.engines
                                    + " / source=" + v.source + "）\n");
                        }
                    }

                    scannedCount++;

                } else if (file.isDirectory()) {
                    scanFolder(file, db, isQuickMode);
                }
            } catch (Exception e) {
                skippedCount++;
            }
        }
    }
    // =========================================================================== //

    // ==============================  建圖（不顯示）  ============================== //
    public static JFreeChart createChart(int scanned, int virus, int skipped, long seconds) {  // 建立長條圖物件
        // --- 只用「一個系列」：數量 ---
        DefaultCategoryDataset dataset = new DefaultCategoryDataset();                         // 建立資料集
        final String SERIES = "數量";                                                          // 單一系列名稱（圖例會顯示這個字）
        dataset.addValue(scanned + skipped, SERIES, "掃描總數");                               // 類別 1
        dataset.addValue(virus,              SERIES, "發現病毒");                               // 類別 2
        dataset.addValue(skipped,            SERIES, "略過掃描");                               // 類別 3

        JFreeChart chart = ChartFactory.createBarChart(                                       // 產生長條圖
                "掃描結果（耗時：" + seconds + " 秒）",                                         // 標題
                "分類", "數量",                                                                 // X/Y 軸
                dataset, PlotOrientation.VERTICAL,                                            // 垂直
                true, true, false);                                                           // 顯示圖例/提示/不啟用連結

        Font font = new Font("Microsoft JhengHei", Font.PLAIN, 16);                           // 微軟正黑體避免亂碼
        chart.getTitle().setFont(font);
        chart.getLegend().setItemFont(font);
        chart.getCategoryPlot().getDomainAxis().setLabelFont(font);
        chart.getCategoryPlot().getDomainAxis().setTickLabelFont(font);
        chart.getCategoryPlot().getRangeAxis().setLabelFont(font);
        chart.getCategoryPlot().getRangeAxis().setTickLabelFont(font);

        BarRenderer renderer = (BarRenderer) chart.getCategoryPlot().getRenderer();           // 渲染器
        renderer.setSeriesPaint(0, new Color(66, 133, 244));                                   // 單一系列顏色：藍
        renderer.setItemMargin(0.0);                                                           // 只有一個系列，間距設 0

        // 數值標籤（因為只有 1 個系列，索引固定 0）
        renderer.setSeriesItemLabelsVisible(0, true);
        renderer.setSeriesItemLabelGenerator(0, new StandardCategoryItemLabelGenerator());
        renderer.setSeriesItemLabelFont(0, font);
        renderer.setSeriesItemLabelPaint(0, Color.BLACK);
        renderer.setSeriesPositiveItemLabelPosition(
                0,
                new ItemLabelPosition(ItemLabelAnchor.OUTSIDE12, TextAnchor.BOTTOM_CENTER, TextAnchor.CENTER, 0.0)
        );
        renderer.setItemLabelAnchorOffset(10);

        // 類別軸邊距（保持或微調都可；這些能避免看起來往左右貼邊）
     // 類別軸邊距
        chart.getCategoryPlot().getDomainAxis().setCategoryMargin(0.3); // 每個分類之間的間距
        chart.getCategoryPlot().getDomainAxis().setLowerMargin(0.05);   // 左邊界
        chart.getCategoryPlot().getDomainAxis().setUpperMargin(0.05);   // 右邊界

        // 控制柱子寬度
        renderer.setMaximumBarWidth(0.1); 


        NumberAxis rangeAxis = (NumberAxis) chart.getCategoryPlot().getRangeAxis();           // Y 軸
        rangeAxis.setStandardTickUnits(NumberAxis.createIntegerTickUnits());                  // 使用整數刻度
        int total  = scanned + skipped;
        int maxVal = Math.max(total, Math.max(virus, skipped));
        int upper  = Math.max(1, (int) Math.ceil(maxVal * 1.15));
        rangeAxis.setRange(0, upper);
        rangeAxis.setUpperMargin(0.15);

        return chart;
    }

    
    // =========================================================================== //

    // ==============================  報告產生＋存檔  ============================== //
    public static String generateReportAndSave() {
        StringBuilder sb = new StringBuilder();
        SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss");

        String startTime = sdf.format(new Date(startTimeMillis));
        String endTime   = sdf.format(new Date());

        sb.append("病毒掃描報告\n\n");
        sb.append("開始時間：").append(startTime).append("\n");
        sb.append("結束時間：").append(endTime).append("\n\n");

        for (String line : virusReportLines) {
            sb.append(line).append("\n");
        }

        sb.append("\n共發現病毒檔案數量：").append(virusCount).append("\n");
        sb.append("總掃描檔案數：").append(scannedCount).append("\n");
        sb.append("略過檔案數量：").append(skippedCount).append("\n");

        //新增雲端統計
        sb.append("\n【雲端檢查統計】\n");
        sb.append("送去雲端檢查的檔案數量：").append(cloudCheckedCount).append("\n");
        sb.append("雲端確認惡意檔案數量：").append(cloudVirusCount).append("\n");

        try (BufferedWriter writer = new BufferedWriter(new FileWriter("report.txt"))) {
            writer.write(sb.toString());
        } catch (IOException e) {
            e.printStackTrace();
        }

        return sb.toString();
    }
    // =========================================================================== //

    // ==============================  同窗顯示報告＋圖表  ============================== //
    public static void showReportAndChart(String reportText, JFreeChart chart) {
        JFrame frame = new JFrame("掃描結果");
        frame.setDefaultCloseOperation(JFrame.DISPOSE_ON_CLOSE);

        JTextArea area = new JTextArea(reportText);
        area.setEditable(false);
        area.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 14));
        JScrollPane left = new JScrollPane(area);

        ChartPanel chartPanel = new ChartPanel(chart);
        chartPanel.setPreferredSize(new Dimension(800, 600));
        JPanel right = new JPanel(new BorderLayout());
        right.add(chartPanel, BorderLayout.CENTER);

        JToolBar bar = new JToolBar();
        bar.setFloatable(false);
        JButton btnOpen = new JButton("開啟 report.txt");
        btnOpen.addActionListener(e -> {
            try { Desktop.getDesktop().open(new File("report.txt")); }
            catch (Exception ex) { JOptionPane.showMessageDialog(frame, "無法開啟 report.txt"); }
        });
        JButton btnCopy = new JButton("複製報告內容");
        btnCopy.addActionListener(e -> { area.requestFocus(); area.selectAll(); area.copy(); });
        bar.add(btnOpen); bar.addSeparator(); bar.add(btnCopy);

        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, left, right);
        split.setResizeWeight(0.45);
        split.setContinuousLayout(true);

        frame.getContentPane().setLayout(new BorderLayout());
        frame.getContentPane().add(bar, BorderLayout.NORTH);
        frame.getContentPane().add(split, BorderLayout.CENTER);

        frame.pack();
        frame.setSize(1100, 700);
        frame.setLocationRelativeTo(null);
        SwingUtilities.invokeLater(() -> {
            frame.setAlwaysOnTop(true);
            frame.setVisible(true);
            frame.toFront();
            new javax.swing.Timer(1200, t -> frame.setAlwaysOnTop(false)).start();
        });
    }
    // =========================================================================== //

    // ==============================  掃描中等待視窗  ============================== //
    public static JDialog showLoadingDialog() {
        JDialog dialog = new JDialog((java.awt.Frame) null, "正在掃描中", false);
        dialog.setDefaultCloseOperation(JDialog.DISPOSE_ON_CLOSE);

        JPanel panel = new JPanel();
        panel.setLayout(new BoxLayout(panel, BoxLayout.Y_AXIS));
        panel.setBorder(BorderFactory.createLineBorder(new Color(180, 180, 180)));
        panel.setBackground(Color.WHITE);

        JLabel label = new JLabel("病毒掃描中，請稍候...", SwingConstants.CENTER);
        label.setFont(new Font("Microsoft JhengHei", Font.BOLD, 16));
        label.setForeground(new Color(50, 50, 50));
        label.setAlignmentX(JComponent.CENTER_ALIGNMENT);

        JProgressBar progressBar = new JProgressBar();
        progressBar.setIndeterminate(true);
        progressBar.setPreferredSize(new Dimension(250, 20));
        progressBar.setAlignmentX(JComponent.CENTER_ALIGNMENT);

        panel.add(Box.createVerticalStrut(20));
        panel.add(label);
        panel.add(Box.createVerticalStrut(10));
        panel.add(progressBar);
        panel.add(Box.createVerticalStrut(20));

        dialog.setContentPane(panel);
        dialog.pack();
        dialog.setLocationRelativeTo(null);
        dialog.setAlwaysOnTop(true);
        dialog.setResizable(false);
        SwingUtilities.invokeLater(() -> {
            dialog.setVisible(true);
            dialog.toFront();
            dialog.requestFocus();
        });

        return dialog;
    }
    // =========================================================================== //
}
