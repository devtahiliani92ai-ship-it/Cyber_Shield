
// ==========================================
// CYBERSHIELD AI - URL DETECTION ENGINE
// Corrected Version
// ==========================================


// 1. GET HTML ELEMENTS

const scanForm = document.getElementById("scanForm");
const urlInput = document.getElementById("urlInput");
const loading = document.getElementById("loading");
const resultSection = document.getElementById("resultSection");

const resultTitle = document.getElementById("resultTitle");
const resultBadge = document.getElementById("resultBadge");
const scannedUrl = document.getElementById("scannedUrl");

const riskScore = document.getElementById("riskScore");
const riskBar = document.getElementById("riskBar");

const featureList = document.getElementById("featureList");
const reasonList = document.getElementById("reasonList");
const historyList = document.getElementById("historyList");


// 2. SUSPICIOUS KEYWORDS

const suspiciousKeywords = [
    "login",
    "verify",
    "update",
    "secure",
    "account",
    "banking",
    "password",
    "wallet",
    "signin",
    "confirm",
    "free-gift",
    "claim",
    "credential",
    "suspended"
];


// 3. URL SHORTENING SERVICES

const shorteners = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly"
];


// 4. SCAN HISTORY

let scanHistory = [];


// 5. URL VALIDATION

function validateURL(input) {

    let normalized = input.trim();

    // Add HTTPS when protocol is missing

    if (!/^https?:\/\//i.test(normalized)) {
        normalized = "https://" + normalized;
    }

    try {

        const url = new URL(normalized);

        if (!["http:", "https:"].includes(url.protocol)) {
            return null;
        }

        if (
            !url.hostname ||
            url.hostname.includes(" ") ||
            url.username ||
            url.password
        ) {
            return null;
        }

        // Accept regular domains, localhost and IP addresses.
        // Reject obvious malformed hostnames.

        const hostname = url.hostname;

        const isIPv4 =
            /^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostname) &&
            hostname.split(".").every(part => Number(part) <= 255);

        const isIPv6 = hostname.startsWith("[") && hostname.endsWith("]");

        const isLocalhost = hostname === "localhost";

        const isDomain =
            hostname.includes(".") &&
            hostname.split(".").every(part =>
                /^[a-z0-9-]+$/i.test(part) &&
                !part.startsWith("-") &&
                !part.endsWith("-")
            );

        if (!(isIPv4 || isIPv6 || isLocalhost || isDomain)) {
            return null;
        }

        return url;

    } catch (error) {
        return null;
    }
}


// 6. MAIN SCAN FUNCTION

scanForm.addEventListener("submit", function(event) {

    event.preventDefault();

    const input = urlInput.value.trim();

    if (!input) {
        alert("Please enter a URL.");
        return;
    }

    const url = validateURL(input);

    if (!url) {
        alert("Invalid URL. Please enter a valid website address.");
        return;
    }

    // Show loading

    resultSection.classList.add("hidden");
    loading.classList.remove("hidden");

    setTimeout(function() {

        try {

            analyzeURL(url, input);

            loading.classList.add("hidden");
            resultSection.classList.remove("hidden");

            resultSection.scrollIntoView({
                behavior: "smooth",
                block: "nearest"
            });

        } catch (error) {

            loading.classList.add("hidden");

            console.error("Scan error:", error);

            alert("An error occurred during scanning. Please try again.");

        }

    }, 500);

});


// 7. URL FEATURE EXTRACTION AND ANALYSIS

function analyzeURL(url, originalInput) {

    const fullURL = url.href.toLowerCase();
    const hostname = url.hostname.toLowerCase();

    let risk = 0;
    let reasons = [];

    // Extract URL characteristics

    const urlLength = fullURL.length;

    const dotCount = (fullURL.match(/\./g) || []).length;

    const https = url.protocol === "https:";

    const ipAddress =
        /^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostname) ||
        hostname.startsWith("[");

    const suspiciousMatches = suspiciousKeywords.filter(
        word => fullURL.includes(word)
    );

    const specialCharacters =
        (originalInput.match(/[^a-zA-Z0-9:/?&=._%-]/g) || []).length;

    const subdomainCount = hostname === "localhost" || ipAddress
        ? 0
        : Math.max(0, hostname.split(".").length - 2);

    const hyphenCount = (hostname.match(/-/g) || []).length;

    const isShortened = shorteners.includes(hostname);

    const hasAtSymbol = originalInput.includes("@");

    const hasEncodedCharacters = /%[0-9a-f]{2}/i.test(fullURL);

    const hasSuspiciousPort =
        url.port !== "" && !["80", "443"].includes(url.port);

    const isPunycode = hostname.includes("xn--");


    // 8. RISK CALCULATION

    if (!https) {

        risk += 2;

        reasons.push("The URL does not use HTTPS.");

    }

    if (ipAddress) {

        risk += 3;

        reasons.push("An IP address is being used instead of a regular domain.");

    }

    if (urlLength > 75) {

        risk += 1;

        reasons.push("The URL is unusually long.");

    }

    if (subdomainCount > 2) {

        risk += 2;

        reasons.push("Multiple subdomain levels were detected.");

    }

    if (hyphenCount >= 3) {

        risk += 1;

        reasons.push("Multiple hyphens were detected in the domain.");

    }

    if (hasAtSymbol) {

        risk += 2;

        reasons.push("An @ symbol was detected in the URL.");

    }

    if (suspiciousMatches.length > 0) {

        risk += Math.min(3, suspiciousMatches.length);

        reasons.push(
            "Suspicious keywords detected: " +
            suspiciousMatches.slice(0, 6).join(", ")
        );

    }

    if (isShortened) {

        risk += 2;

        reasons.push("The URL uses a URL-shortening service.");

    }

    if (hasEncodedCharacters) {

        risk += 1;

        reasons.push("Encoded characters were detected.");

    }

    if (hasSuspiciousPort) {

        risk += 1;

        reasons.push("A non-standard port was detected.");

    }

    if (isPunycode) {

        risk += 2;

        reasons.push("The domain uses Punycode encoding.");

    }

    if (hostname.split(".").some(part => part.length > 35)) {

        risk += 1;

        reasons.push("An unusually long domain component was detected.");

    }


    // Keep score between 0 and 10

    risk = Math.min(10, risk);


    // 9. CLASSIFICATION

    let classification;
    let badgeClass;
    let title;

    if (isShortened || risk >= 4) {

        classification = "SUSPICIOUS";
        badgeClass = "suspicious";
        title = "Potentially Malicious";

    } else if (risk >= 2) {

        classification = "NEEDS REVIEW";
        badgeClass = "unknown";
        title = "Needs Further Verification";

    } else {

        classification = "LOW PATTERN RISK";
        badgeClass = "safe";
        title = "No Obvious Suspicious Patterns";

    }


    // Additional explanations

    if (https) {

        reasons.push(
            "HTTPS is enabled. However, encryption alone does not prove legitimacy."
        );

    }

    if (suspiciousMatches.length === 0) {

        reasons.push(
            "No predefined suspicious keywords were detected."
        );

    }

    if (reasons.length === 0) {

        reasons.push(
            "No obvious suspicious URL patterns were identified."
        );

    }


    // 10. DISPLAY RESULTS

    resultTitle.textContent = title;

    resultBadge.textContent = classification;

    resultBadge.className = "result-badge " + badgeClass;

    scannedUrl.textContent = originalInput;

    riskScore.textContent = risk;

    riskBar.style.width = (risk * 10) + "%";


    if (risk >= 4) {

        riskBar.style.background = "#d94355";

    } else if (risk >= 2) {

        riskBar.style.background = "#d58a16";

    } else {

        riskBar.style.background = "#159b67";

    }


    // 11. DISPLAY EXTRACTED FEATURES

    const features = [

        ["URL Length", urlLength + " characters"],

        ["Dot Count", dotCount],

        ["HTTPS Enabled", https ? "Yes" : "No"],

        ["IP Address", ipAddress ? "Detected" : "Not detected"],

        ["Subdomains", subdomainCount],

        ["Suspicious Keywords", suspiciousMatches.length],

        ["Special Characters", specialCharacters],

        ["URL Shortener", isShortened ? "Detected" : "Not detected"]

    ];

    featureList.replaceChildren();

    features.forEach(function(feature) {

        const row = document.createElement("div");

        row.className = "feature";

        const name = document.createElement("span");

        name.textContent = feature[0];

        const value = document.createElement("strong");

        value.textContent = feature[1];

        row.append(name, value);

        featureList.appendChild(row);

    });


    // 12. DISPLAY SECURITY REASONS

    reasonList.replaceChildren();

    reasons.forEach(function(reason) {

        const item = document.createElement("li");

        item.textContent = reason;

        reasonList.appendChild(item);

    });


    // 13. SAVE SCAN HISTORY

    addHistory(originalInput, classification, risk);

}


// 14. ADD HISTORY

function addHistory(url, status, risk) {

    scanHistory.unshift({

        url: url,

        status: status,

        risk: risk

    });

    // Keep only the latest 8 scans

    scanHistory = scanHistory.slice(0, 8);

    displayHistory();

}


// 15. DISPLAY HISTORY

function displayHistory() {

    historyList.replaceChildren();

    if (scanHistory.length === 0) {

        const empty = document.createElement("p");

        empty.className = "empty-history";

        empty.textContent = "No URLs scanned yet.";

        historyList.appendChild(empty);

        return;

    }

    scanHistory.forEach(function(item) {

        const row = document.createElement("div");

        row.className = "history-item";

        const address = document.createElement("span");

        address.className = "history-url";

        address.textContent = item.url;

        const status = document.createElement("span");

        status.className = "history-status";

        status.textContent =
            item.status + " | " + item.risk + "/10";

        row.append(address, status);

        historyList.appendChild(row);

    });

}


// 16. EXAMPLE URL BUTTONS

document.querySelectorAll(".example-btn").forEach(function(button) {

    button.addEventListener("click", function() {

        urlInput.value = button.dataset.url;

        urlInput.focus();

    });

});


// 17. RESET SCANNER

document.getElementById("resetButton").addEventListener("click", function() {

    urlInput.value = "";

    resultSection.classList.add("hidden");

    urlInput.focus();

});


// 18. CLEAR HISTORY

document.getElementById("clearHistory").addEventListener("click", function() {

    scanHistory = [];

    displayHistory();

});
