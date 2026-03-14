import java.io.BufferedReader; // 匯入 BufferedReader，用來逐行讀取文字資料
import java.io.InputStream; // 匯入 InputStream，從內嵌資源讀取資料
import java.io.InputStreamReader; // 匯入 InputStreamReader，將 InputStream 轉為文字資料流
import java.util.HashSet; // 匯入 HashSet，用來儲存病毒雜湊值並提供快速查詢

public class VirusDatabase {

    private HashSet<String> hashSet; // 建立 HashSet，存放病毒雜湊值（SHA-256）

    // 建構子：從內嵌資源 virus_db.txt 載入病毒資料
    public VirusDatabase() {
        hashSet = new HashSet<>(); // 初始化雜湊集合

        try {
            // 取得 /virus_db.txt 這個資源檔案的輸入串流（位於 src 根目錄）
            InputStream is = getClass().getResourceAsStream("/virus_db.txt");

            // 若找不到資源，印出錯誤訊息並跳出
            if (is == null) {
                System.err.println("找不到 virus_db.txt，請確認是否已正確打包至 JAR");
                return;
            }

            // 將輸入串流轉為可讀取文字的 BufferedReader（逐行讀取）
            BufferedReader reader = new BufferedReader(new InputStreamReader(is));
            String line; // 暫存每一行讀入的雜湊字串

            // 逐行讀取病毒資料檔，直到讀到底（null）
            while ((line = reader.readLine()) != null) {
                hashSet.add(line.trim().toLowerCase()); // 去除空白轉小寫後加入集合
            }

            reader.close(); // 關閉讀取器，釋放資源

        } catch (Exception e) {
            // 若發生讀取錯誤（例如 I/O 錯誤），印出堆疊追蹤
            e.printStackTrace();
        }
    }

    // 判斷給定的雜湊值是否存在於病毒資料庫中
    public boolean isVirus(String hash) {
        return hashSet.contains(hash.toLowerCase()); // 忽略大小寫查詢是否存在
    }
}
