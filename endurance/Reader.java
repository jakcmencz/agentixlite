import java.net.*;
import java.io.*;
import java.util.*;
import org.json.JSONObject;
import android.os.SystemClock;
import android.os.Build;

public final class Reader {
    public static void main(String[] args) throws Exception {
        System.out.println("Emulator "+Build.MODEL+" API "+Build.VERSION.SDK_INT);
        long start=SystemClock.elapsedRealtime(), due=start+60000;
        int n=0, errors=0;
        ArrayList<Long> ms=new ArrayList<>();
        while(SystemClock.elapsedRealtime()-start<14400000) {
            long t=SystemClock.elapsedRealtime();
            HttpURLConnection c=(HttpURLConnection)new URL("http://127.0.0.1:8765/mcp").openConnection();
            try {
                c.setConnectTimeout(4000);
                c.setReadTimeout(5000);
                c.setDoOutput(true);
                c.setRequestMethod("POST");
                c.setRequestProperty("Content-Type","application/json");
                c.setRequestProperty("Accept","application/json, text/event-stream");
                String req="{\"jsonrpc\":\"2.0\",\"id\":"+n+",\"method\":\"tools/call\",\"params\":{\"name\":\"agentix_shadow_summary\",\"arguments\":{}}}";
                try(OutputStream os=c.getOutputStream()){os.write(req.getBytes("UTF-8"));}
                if(c.getResponseCode()!=200) throw new IOException("HTTP "+c.getResponseCode());
                String line;
                try(BufferedReader br=new BufferedReader(new InputStreamReader(c.getInputStream(),"UTF-8"))){line=br.readLine();}
                JSONObject r=new JSONObject(line);
                JSONObject data=new JSONObject(r.getJSONObject("result").getJSONArray("content").getJSONObject(0).getString("text"));
                if(r.getInt("id")!=n || !"shadow".equals(data.getString("mode")) || data.getInt("bans")!=0 || data.getInt("processing_errors")!=0)
                    throw new IOException("unexpected summary");
                ms.add(SystemClock.elapsedRealtime()-t);
            } catch(Exception e) {
                if(++errors<=10)System.out.println(e.toString());
                if(errors>=40)throw e;
            } finally { c.disconnect(); }
            n++;
            if(SystemClock.elapsedRealtime()>=due) {
                Collections.sort(ms);
                System.out.println("elapsed_ms="+(SystemClock.elapsedRealtime()-start)+" requests="+n+" errors="+errors+" p95_ms="+(ms.isEmpty()?-1:ms.get((ms.size()-1)*95/100)));
                ms.clear(); due+=60000;
            }
            Thread.sleep(Math.max(0,500-(SystemClock.elapsedRealtime()-t)));
        }
        System.out.println("Finished requests="+n+" errors="+errors);
        if(n<14400 || errors!=0) System.exit(1);
    }
}
