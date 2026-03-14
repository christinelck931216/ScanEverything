import java.io.FileInputStream; // 匯入 FileInputStream，用來讀取檔案內容
import java.security.MessageDigest; // 匯入 MessageDigest，用來產生雜湊值

public class HashUtil {

    // 定義一個靜態方法，用來取得某個檔案的 SHA-256 雜湊值
    public static String getSHA256(String filePath) {
        try (FileInputStream fis = new FileInputStream(filePath)) { // 建立檔案輸入串流，並用 try-with-resources 自動關閉

            MessageDigest digest = MessageDigest.getInstance("SHA-256"); // 建立 SHA-256 雜湊演算法實例
            byte[] buffer = new byte[8192]; // 建立一個 8192 bytes 的緩衝區，用來分批讀取檔案內容
            int bytesRead = 0; // 紀錄每次實際讀入的位元組數

            // 讀取整個檔案，並逐步將內容餵給雜湊演算法
            while ((bytesRead = fis.read(buffer)) != -1) { // 若尚未讀到檔案尾端
                digest.update(buffer, 0, bytesRead); // 將目前讀入的區塊更新到 MessageDigest 中
            }

            byte[] hashBytes = digest.digest(); // 完成雜湊計算，取得雜湊值（為 byte 陣列）

            StringBuilder sb = new StringBuilder(); // 用來組合雜湊值的字串版本
            for (byte b : hashBytes) { // 將每個 byte 轉為 16 進位字串並附加到 StringBuilder 中
                sb.append(String.format("%02x", b)); // %02x 表示轉成兩位數的十六進位字串（補零）
            }

            return sb.toString(); // 回傳完整的 SHA-256 字串
        } catch (Exception e) {
            return ""; // 若發生任何例外錯誤（例如檔案不存在），則回傳空字串
        }
    }
}
