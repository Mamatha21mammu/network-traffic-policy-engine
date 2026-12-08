package dip.fsd.engine;

import java.util.*;

/**
 * Turns a domain name into an application name by SUFFIX match on whole labels,
 * so "rr2.googlevideo.com" -> YouTube but "notyoutube.com" -> nothing.
 */
public final class AppClassifier {

    private AppClassifier() { }

    private static final Map<String, String> SUFFIX = new HashMap<>();
    private static final Map<String, String> CANONICAL = new HashMap<>();   // lower-case user spelling -> app name

    private static void app(String name, String... suffixes) {
        CANONICAL.put(name.toLowerCase(Locale.ROOT), name);
        for (String s : suffixes) SUFFIX.put(s, name);
    }

    static {
        app("YouTube", "youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "youtube-nocookie.com");
        app("Google", "google.com", "google.co.in", "gstatic.com", "googleapis.com", "googleusercontent.com",
                "ggpht.com", "doubleclick.net", "googlesyndication.com", "googleadservices.com",
                "googletagmanager.com", "google-analytics.com", "withgoogle.com", "googlezip.net");
        app("Facebook", "facebook.com", "fbcdn.net", "fb.com", "facebook.net");
        app("Instagram", "instagram.com", "cdninstagram.com");
        app("WhatsApp", "whatsapp.com", "whatsapp.net");
        app("Twitter/X", "twitter.com", "x.com", "twimg.com", "t.co");
        app("Netflix", "netflix.com", "nflxvideo.net", "nflximg.net");
        app("Amazon", "amazon.com", "amazonaws.com", "amazon.in", "cloudfront.net", "media-amazon.com");
        app("Microsoft", "microsoft.com", "msftconnecttest.com", "live.com", "office.com", "office365.com",
                "microsoftonline.com", "bing.com", "windows.com", "azure.com", "msn.com", "skype.com");
        app("Apple", "apple.com", "icloud.com", "mzstatic.com", "apple-dns.net");
        app("TikTok", "tiktok.com", "tiktokcdn.com", "tiktokv.com", "byteoversea.com", "ibytedtos.com");
        app("Spotify", "spotify.com", "scdn.co", "spotifycdn.com");
        app("Zoom", "zoom.us", "zoom.com", "zoomgov.com");
        app("Discord", "discord.com", "discordapp.com", "discord.gg", "discordapp.net");
        app("GitHub", "github.com", "githubusercontent.com", "githubassets.com", "github.io");
        app("Cloudflare", "cloudflare.com", "cloudflare-dns.com", "cloudflareinsights.com");
        app("ChatGPT", "chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com");
        app("Claude", "claude.ai", "anthropic.com");
        app("LeetCode", "leetcode.com", "leetcode.cn");
        app("Telegram", "telegram.org", "t.me", "telegra.ph");
        app("Reddit", "reddit.com", "redd.it", "redditmedia.com", "redditstatic.com");
        app("LinkedIn", "linkedin.com", "licdn.com");
        app("Wikipedia", "wikipedia.org", "wikimedia.org");
        app("Snapchat", "snapchat.com", "sc-cdn.net");
        app("Twitch", "twitch.tv", "ttvnw.net", "jtvnw.net");
        CANONICAL.put("twitter", "Twitter/X");
        CANONICAL.put("x", "Twitter/X");
    }

    /** @return the application a domain belongs to, or null if unknown. */
    public static String classify(String domain) {
        if (domain == null) return null;
        int start = 0;
        while (true) {
            String app = SUFFIX.get(start == 0 ? domain : domain.substring(start));
            if (app != null) return app;
            int dot = domain.indexOf('.', start);
            if (dot < 0) return null;
            start = dot + 1;
        }
    }

    /** @return the official spelling of an application name given by a user, or null if we don't know it. */
    public static String canonical(String userInput) {
        return userInput == null ? null : CANONICAL.get(userInput.trim().toLowerCase(Locale.ROOT));
    }

    public static List<String> knownApps() {
        return new ArrayList<>(new TreeSet<>(SUFFIX.values()));
    }
}
