// --- ShieldCrypt Frontend Client Script ---

// Custom Wordlist for Passphrase Generator (200 words)
const wordlist = [
    'shadow', 'magnet', 'forest', 'valley', 'winter', 'summer', 'autumn', 'spring', 'mountain', 'river',
    'ocean', 'desert', 'falcon', 'eagle', 'panther', 'crypto', 'shield', 'secure', 'matrix', 'beacon',
    'galaxy', 'planet', 'cosmic', 'anchor', 'bridge', 'castle', 'temple', 'palace', 'harbor', 'voyage',
    'summit', 'glacier', 'canyon', 'meadow', 'island', 'jungle', 'fossil', 'meteor', 'nebula', 'aurora',
    'comet', 'vortex', 'quasar', 'pulsar', 'phoenix', 'dragon', 'griffin', 'sphinx', 'chimera', 'kraken',
    'wizard', 'knight', 'archer', 'shield', 'helmet', 'armour', 'quiver', 'potion', 'scroll', 'amulet',
    'lantern', 'candle', 'compass', 'spyglass', 'journal', 'canvas', 'marble', 'granite', 'bronze', 'silver',
    'golden', 'copper', 'nickel', 'quartz', 'amber', 'ruby', 'jasper', 'cobalt', 'indigo', 'violet',
    'crimson', 'scarlet', 'emerald', 'sapphire', 'crystal', 'diamond', 'timber', 'bamboo', 'willow', 'redwood',
    'cypress', 'sequoia', 'heather', 'clover', 'orchid', 'jasmine', 'whisper', 'thunder', 'lightning', 'blizzard',
    'monsoon', 'cyclone', 'typhoon', 'tornado', 'tempest', 'breeze', 'zephyr', 'gravity', 'velocity', 'momentum',
    'friction', 'inertia', 'entropy', 'quantum', 'electron', 'neutron', 'proton', 'nucleus', 'molecule', 'catalyst',
    'isotope', 'horizon', 'zenith', 'nadir', 'eclipse', 'solstice', 'equinox', 'pioneer', 'voyager', 'odyssey',
    'journey', 'passage', 'transit', 'compass', 'astral', 'stellar', 'solar', 'lunar', 'polar', 'auroral',
    'marine', 'naval', 'aerial', 'alpine', 'urban', 'rural', 'exotic', 'mystic', 'hidden', 'silent',
    'golden', 'silver', 'bronze', 'copper', 'carbon', 'silicon', 'oxygen', 'helium', 'sodium', 'potassium',
    'calcium', 'iron', 'steel', 'titanium', 'chrome', 'cobalt', 'nickel', 'timber', 'spark', 'flare',
    'ember', 'cinder', 'blaze', 'flicker', 'riddle', 'puzzle', 'legacy', 'rumor', 'fable', 'legend',
    'mirage', 'echo', 'shadow', 'glimmer', 'shiver', 'breeze', 'frost', 'chill', 'dawn', 'dusk'
];

const specialCharsSet = "!@#$%^&*()_+-=[]{}|;':\",./<>?~` ";

// Application State
const state = {
    user: null, // Logged in user info
    apiAbortController: null,
    apiDebounceTimeout: null,
    dbCheckDebounceTimeout: null
};

// --- Cryptography & Helper Functions ---

function getSecureRandomInt(min, max) {
    const range = max - min;
    const bytesNeeded = Math.ceil(Math.log2(range) / 8);
    if (bytesNeeded > 4) throw new Error("Range too large");
    
    const randomBuffer = new Uint32Array(1);
    let randomVal;
    
    do {
        crypto.getRandomValues(randomBuffer);
        randomVal = randomBuffer[0];
    } while (randomVal >= Math.floor(4294967296 / range) * range);
    
    return min + (randomVal % range);
}

async function sha1(message) {
    const msgBuffer = new TextEncoder().encode(message);
    const hashBuffer = await crypto.subtle.digest('SHA-1', msgBuffer);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
}

function formatCrackTime(seconds) {
    if (seconds === 0) return "Instant";
    if (seconds < 1) return "< 1 second";
    if (seconds < 60) return `${Math.round(seconds)} seconds`;
    
    const minutes = seconds / 60;
    if (minutes < 60) return `${Math.round(minutes)} minutes`;
    
    const hours = minutes / 60;
    if (hours < 24) return `${Math.round(hours)} hours`;
    
    const days = hours / 24;
    if (days < 365) return `${Math.round(days)} days`;
    
    const years = days / 365.25;
    if (years < 1000) return `${Math.round(years)} years`;
    
    if (years < 1e9) {
        return `${(years / 1000).toFixed(1)}k years`;
    }
    if (years < 1e12) {
        return `${(years / 1e6).toFixed(1)}M years`;
    }
    if (years < 1e15) {
        return `${(years / 1e9).toFixed(1)}B years (Age of Universe is ~13.8B)`;
    }
    
    const exponent = Math.floor(Math.log10(years));
    const coefficient = (years / Math.pow(10, exponent)).toFixed(1);
    return `${coefficient} × 10<sup>${exponent}</sup> years`;
}

function calculateEntropyMetrics(password) {
    if (!password) {
        return { entropy: 0, poolSize: 0 };
    }
    
    let poolSize = 0;
    let hasLower = false;
    let hasUpper = false;
    let hasNumber = false;
    let hasSpecial = false;
    
    for (let i = 0; i < password.length; i++) {
        const char = password[i];
        if (/[a-z]/.test(char)) hasLower = true;
        else if (/[A-Z]/.test(char)) hasUpper = true;
        else if (/[0-9]/.test(char)) hasNumber = true;
        else if (specialCharsSet.includes(char)) hasSpecial = true;
        else hasSpecial = true;
    }
    
    if (hasLower) poolSize += 26;
    if (hasUpper) poolSize += 26;
    if (hasNumber) poolSize += 10;
    if (hasSpecial) poolSize += 33;
    
    if (poolSize === 0) poolSize = 1;
    
    const entropy = password.length * Math.log2(poolSize);
    return { entropy, poolSize };
}

// --- DOM Cache ---
const el = {
    pwdInput: document.getElementById('password-input'),
    togglePwdBtn: document.getElementById('toggle-password'),
    eyeOpenIcon: document.getElementById('eye-open'),
    eyeClosedIcon: document.getElementById('eye-closed'),
    
    strengthBadge: document.getElementById('strength-badge'),
    strengthScore: document.getElementById('strength-score'),
    progressBar: document.getElementById('progress-bar'),
    
    entropyValue: document.getElementById('entropy-value'),
    entropyStatus: document.getElementById('entropy-status'),
    crackTime: document.getElementById('crack-time'),
    
    // Checklist items
    ruleLength: document.getElementById('rule-length'),
    ruleLengthStrong: document.getElementById('rule-length-strong'),
    ruleLower: document.getElementById('rule-lower'),
    ruleUpper: document.getElementById('rule-upper'),
    ruleNumber: document.getElementById('rule-number'),
    ruleSpecial: document.getElementById('rule-special'),
    ruleUnique: document.getElementById('rule-unique'),
    
    // Verification Cards
    leakStatusBadge: document.getElementById('leak-status-badge'),
    leakResultMsg: document.getElementById('leak-result-message'),
    kAnonViz: document.getElementById('k-anon-viz'),
    fullSha1: document.getElementById('full-sha1'),
    sha1Prefix: document.getElementById('sha1-prefix'),
    sha1Suffix: document.getElementById('sha1-suffix'),
    
    // Server Auth and DB elements
    userDisplay: document.getElementById('user-display'),
    btnLogout: document.getElementById('btn-logout'),
    dbStatusBadge: document.getElementById('db-status-badge'),
    dbGuestPanel: document.getElementById('db-guest-panel'),
    dbUserPanel: document.getElementById('db-user-panel'),
    
    tabAuthLogin: document.getElementById('tab-auth-login'),
    tabAuthRegister: document.getElementById('tab-auth-register'),
    authForm: document.getElementById('auth-form'),
    authUsername: document.getElementById('auth-username'),
    authPassword: document.getElementById('auth-password'),
    btnAuthSubmit: document.getElementById('btn-auth-submit'),
    authErrorMsg: document.getElementById('auth-error-msg'),
    
    dbResultMsg: document.getElementById('db-result-message'),
    btnSaveDb: document.getElementById('btn-save-db'),
    dbHashesContainer: document.getElementById('db-hashes-container'),
    dbHashesBody: document.getElementById('db-hashes-body'),
    
    // Alternatives Generator
    tabGenChar: document.getElementById('tab-gen-char'),
    tabGenPhrase: document.getElementById('tab-gen-phrase'),
    panelGenChar: document.getElementById('panel-gen-char'),
    panelGenPhrase: document.getElementById('panel-gen-phrase'),
    sliderLength: document.getElementById('gen-length'),
    lengthVal: document.getElementById('length-val'),
    sliderWords: document.getElementById('gen-words'),
    wordsVal: document.getElementById('words-val'),
    selectSeparator: document.getElementById('gen-separator'),
    optUpper: document.getElementById('opt-upper'),
    optLower: document.getElementById('opt-lower'),
    optNumber: document.getElementById('opt-number'),
    optSpecial: document.getElementById('opt-special'),
    optCapitalize: document.getElementById('opt-capitalize'),
    optAddNumber: document.getElementById('opt-add-number'),
    btnGenerate: document.getElementById('btn-generate'),
    
    generatorOutputContainer: document.getElementById('generator-output-container'),
    generatedPasswordDisplay: document.getElementById('generated-password-display'),
    btnCopyGenerated: document.getElementById('btn-copy-generated'),
    copyTooltip: document.getElementById('copy-tooltip'),
    generatedEntropy: document.getElementById('generated-entropy'),
    btnApplyGenerated: document.getElementById('btn-apply-generated')
};

// --- Interactive Logic ---

// 1. Password visibility toggle
el.togglePwdBtn.addEventListener('click', () => {
    const isPassword = el.pwdInput.type === 'password';
    el.pwdInput.type = isPassword ? 'text' : 'password';
    el.eyeOpenIcon.classList.toggle('hidden', isPassword);
    el.eyeClosedIcon.classList.toggle('hidden', !isPassword);
});

// 2. Real-Time Password Analyzer Main Logic
async function analyzePassword() {
    const pwd = el.pwdInput.value;
    
    if (!pwd) {
        resetEvaluatorUI();
        cancelAPIRequests();
        resetDBCheckStatus();
        return;
    }
    
    const { entropy, poolSize } = calculateEntropyMetrics(pwd);
    const validations = evaluateChecklistRules(pwd);
    const score = calculateVisualScore(entropy, validations);
    updateVisualScoreUI(score, entropy, pwd);
    
    const guessRate = 1e10;
    const combinations = Math.pow(2, entropy);
    const secondsToCrack = combinations / guessRate;
    el.crackTime.innerHTML = formatCrackTime(secondsToCrack);

    // Call server to evaluate reuse check if logged in
    if (state.user) {
        el.btnSaveDb.removeAttribute('disabled');
        
        clearTimeout(state.dbCheckDebounceTimeout);
        state.dbCheckDebounceTimeout = setTimeout(() => {
            checkServerPasswordHistory(pwd);
        }, 300);
    }
    
    // Debounce breach checking API
    clearTimeout(state.apiDebounceTimeout);
    state.apiDebounceTimeout = setTimeout(() => {
        runPwnedAPICheck(pwd);
    }, 450);
}

function evaluateChecklistRules(pwd) {
    const checks = {
        length: pwd.length >= 8,
        lengthStrong: pwd.length >= 12,
        lower: /[a-z]/.test(pwd),
        upper: /[A-Z]/.test(pwd),
        number: /[0-9]/.test(pwd),
        special: Array.from(pwd).some(c => specialCharsSet.includes(c)),
        unique: false
    };
    
    if (pwd.length > 0) {
        const uniqueSet = new Set(pwd);
        checks.unique = (uniqueSet.size / pwd.length) >= 0.5;
    }
    
    updateRuleCheckDOM(el.ruleLength, checks.length);
    updateRuleCheckDOM(el.ruleLengthStrong, checks.lengthStrong);
    updateRuleCheckDOM(el.ruleLower, checks.lower);
    updateRuleCheckDOM(el.ruleUpper, checks.upper);
    updateRuleCheckDOM(el.ruleNumber, checks.number);
    updateRuleCheckDOM(el.ruleSpecial, checks.special);
    updateRuleCheckDOM(el.ruleUnique, checks.unique);
    
    return checks;
}

function updateRuleCheckDOM(element, isValid) {
    if (isValid) {
        element.classList.remove('invalid');
        element.classList.add('valid');
    } else {
        element.classList.remove('valid');
        element.classList.add('invalid');
    }
}

function calculateVisualScore(entropy, validations) {
    let checklistPassedCount = 0;
    for (const key in validations) {
        if (validations[key] === true) checklistPassedCount++;
    }
    const checklistScore = (checklistPassedCount / 7) * 70;
    const entropyScore = Math.min(30, (entropy / 80) * 30);
    return Math.round(checklistScore + entropyScore);
}

function updateVisualScoreUI(score, entropy, pwd) {
    let label = "Weak";
    let colorClass = "weak";
    let scoreColor = "var(--color-weak)";
    
    if (score > 90) {
        label = "Excellent";
        colorClass = "excellent";
        scoreColor = "var(--color-excellent)";
    } else if (score > 70) {
        label = "Strong";
        colorClass = "strong";
        scoreColor = "var(--color-strong)";
    } else if (score > 50) {
        label = "Good";
        colorClass = "good";
        scoreColor = "var(--color-good)";
    } else if (score > 30) {
        label = "Fair";
        colorClass = "fair";
        scoreColor = "var(--color-fair)";
    }
    
    el.strengthBadge.innerText = label;
    el.strengthBadge.className = `badge ${colorClass}`;
    
    el.strengthScore.innerText = `${score}% Score`;
    el.strengthScore.style.color = scoreColor;
    
    el.progressBar.style.width = `${score}%`;
    el.progressBar.style.backgroundColor = scoreColor;
    
    el.entropyValue.innerText = `${entropy.toFixed(1)} bits`;
    
    let entropyStatusMsg = "Very low randomness";
    if (entropy >= 80) entropyStatusMsg = "Cryptographically secure randomness";
    else if (entropy >= 60) entropyStatusMsg = "High mathematical complexity";
    else if (entropy >= 36) entropyStatusMsg = "Moderate mathematical complexity";
    else if (entropy >= 28) entropyStatusMsg = "Low mathematical complexity";
    
    el.entropyStatus.innerText = entropyStatusMsg;
}

function resetEvaluatorUI() {
    el.strengthBadge.innerText = "Empty";
    el.strengthBadge.className = "badge empty";
    el.strengthScore.innerText = "0% Score";
    el.strengthScore.style.color = "var(--color-empty)";
    el.progressBar.style.width = "0%";
    el.progressBar.style.backgroundColor = "var(--color-empty)";
    
    el.entropyValue.innerText = "0.0 bits";
    el.entropyStatus.innerText = "No entropy";
    el.crackTime.innerText = "Instant";
    
    const listItems = el.checklist.querySelectorAll('li');
    listItems.forEach(li => {
        li.className = "check-item invalid";
    });
    
    el.btnSaveDb.setAttribute('disabled', 'true');
}

el.pwdInput.addEventListener('input', analyzePassword);

// 3. HaveIBeenPwned k-Anonymity API integration
function cancelAPIRequests() {
    if (state.apiAbortController) {
        state.apiAbortController.abort();
        state.apiAbortController = null;
    }
    el.leakStatusBadge.innerText = "Waiting for input";
    el.leakStatusBadge.className = "badge-mini status-info";
    el.leakResultMsg.innerText = "Enter a password to run the secure lookup.";
    el.leakResultMsg.className = "alert-box alert-neutral";
    el.kAnonViz.classList.add('hidden');
}

async function runPwnedAPICheck(pwd) {
    if (!pwd) return;
    el.leakStatusBadge.innerText = "Analyzing...";
    el.leakStatusBadge.className = "badge-mini status-info";
    
    let hash;
    try {
        hash = await sha1(pwd);
    } catch (e) {
        console.error("Local SHA-1 failed", e);
        el.leakStatusBadge.innerText = "Error";
        el.leakStatusBadge.className = "badge-mini status-danger";
        el.leakResultMsg.innerText = "Failed to run cryptographic operations locally.";
        el.leakResultMsg.className = "alert-box alert-danger";
        return;
    }
    
    const prefix = hash.substring(0, 5).toUpperCase();
    const suffix = hash.substring(5).toUpperCase();
    
    el.fullSha1.innerText = hash;
    el.sha1Prefix.innerText = prefix;
    el.sha1Suffix.innerText = suffix;
    el.kAnonViz.classList.remove('hidden');
    
    if (state.apiAbortController) {
        state.apiAbortController.abort();
    }
    state.apiAbortController = new AbortController();
    
    try {
        const url = `https://api.pwnedpasswords.com/range/${prefix}`;
        const response = await fetch(url, { signal: state.apiAbortController.signal });
        
        if (!response.ok) throw new Error(`API error code: ${response.status}`);
        
        const data = await response.text();
        const matches = data.split('\r\n');
        
        let matchCount = 0;
        for (const line of matches) {
            const [lineSuffix, countStr] = line.split(':');
            if (lineSuffix === suffix) {
                matchCount = parseInt(countStr, 10);
                break;
            }
        }
        
        if (matchCount > 0) {
            el.leakStatusBadge.innerText = "Leaked";
            el.leakStatusBadge.className = "badge-mini status-danger";
            el.leakResultMsg.innerHTML = `⚠️ <strong>Breach Detected:</strong> This password has been seen <strong>${matchCount.toLocaleString()}</strong> times in data breaches. Do not use this!`;
            el.leakResultMsg.className = "alert-box alert-danger";
        } else {
            el.leakStatusBadge.innerText = "Safe";
            el.leakStatusBadge.className = "badge-mini status-success";
            el.leakResultMsg.innerText = "🛡️ Safe: No leaks detected in public breach data.";
            el.leakResultMsg.className = "alert-box alert-success";
        }
    } catch (err) {
        if (err.name === 'AbortError') return;
        el.leakStatusBadge.innerText = "Offline";
        el.leakStatusBadge.className = "badge-mini status-info";
        el.leakResultMsg.innerText = "⚠️ Could not connect to breach verification network. Check internet connection.";
        el.leakResultMsg.className = "alert-box alert-warning";
    }
}

// 4. Server Integration for Accounts, Sessions, and SQLite history checks

function resetDBCheckStatus() {
    el.dbResultMsg.innerText = "Enter password to analyze reuse.";
    el.dbResultMsg.className = "alert-box alert-neutral";
}

// Check session state on load
async function checkAuthSession() {
    try {
        const response = await fetch('/api/user/history');
        if (response.ok) {
            const data = await response.json();
            // Logged in!
            state.user = { username: data.username };
            toggleAuthUI(true);
            renderHistoryTable(data.history);
        } else {
            // Not logged in
            state.user = null;
            toggleAuthUI(false);
        }
    } catch (e) {
        console.error("Session check failed", e);
        state.user = null;
        toggleAuthUI(false);
    }
}

function toggleAuthUI(isLoggedIn) {
    if (isLoggedIn) {
        el.userDisplay.innerText = state.user.username;
        el.userDisplay.classList.add('user-badge');
        el.btnLogout.classList.remove('hidden');
        el.dbStatusBadge.innerText = "Connected";
        el.dbStatusBadge.className = "badge-mini status-success";
        
        el.dbGuestPanel.classList.add('hidden');
        el.dbUserPanel.classList.remove('hidden');
    } else {
        el.userDisplay.innerText = "Guest Mode";
        el.userDisplay.classList.remove('user-badge');
        el.btnLogout.classList.add('hidden');
        el.dbStatusBadge.innerText = "Guest";
        el.dbStatusBadge.className = "badge-mini status-info";
        
        el.dbGuestPanel.classList.remove('hidden');
        el.dbUserPanel.classList.add('hidden');
    }
}

// Handle Auth Tabs toggling
el.tabAuthLogin.addEventListener('click', () => {
    el.tabAuthLogin.classList.add('active');
    el.tabAuthRegister.classList.remove('active');
    el.btnAuthSubmit.innerText = "Sign In";
    el.authErrorMsg.classList.add('hidden');
});

el.tabAuthRegister.addEventListener('click', () => {
    el.tabAuthRegister.classList.add('active');
    el.tabAuthLogin.classList.remove('active');
    el.btnAuthSubmit.innerText = "Register Account";
    el.authErrorMsg.classList.add('hidden');
});

// Auth form submission
el.authForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    el.authErrorMsg.classList.add('hidden');
    
    const username = el.authUsername.value;
    const password = el.authPassword.value;
    const mode = el.btnAuthSubmit.innerText === "Sign In" ? "login" : "register";
    const endpoint = `/api/auth/${mode}`;
    
    try {
        const response = await fetch(endpoint, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username, password })
        });
        
        const result = await response.json();
        
        if (!response.ok) {
            el.authErrorMsg.innerText = result.error || "Authentication failed.";
            el.authErrorMsg.classList.remove('hidden');
            return;
        }
        
        // Success
        el.authUsername.value = "";
        el.authPassword.value = "";
        
        if (mode === "register") {
            // Automatically log in after registration
            // We'll show an alert or just perform login automatically.
            // Our server register endpoint automatically sets the session cookie!
            state.user = { username };
            toggleAuthUI(true);
            await loadUserHistoryData();
        } else {
            state.user = { username };
            toggleAuthUI(true);
            await loadUserHistoryData();
        }
        
        // If password is in analyzer, trigger analyzer refresh
        if (el.pwdInput.value) {
            analyzePassword();
        }
        
    } catch (err) {
        console.error("Auth request failed", err);
        el.authErrorMsg.innerText = "Network connection failed.";
        el.authErrorMsg.classList.remove('hidden');
    }
});

// Logout action
el.btnLogout.addEventListener('click', async () => {
    try {
        await fetch('/api/auth/logout', { method: 'POST' });
        state.user = null;
        toggleAuthUI(false);
        resetEvaluatorUI();
        el.pwdInput.value = "";
        resetDBCheckStatus();
    } catch (e) {
        console.error("Logout failed", e);
    }
});

// Fetch User database history
async function loadUserHistoryData() {
    try {
        const response = await fetch('/api/user/history');
        if (response.ok) {
            const data = await response.json();
            renderHistoryTable(data.history);
        }
    } catch (e) {
        console.error("Failed to load user history table", e);
    }
}

// Render SQLite history signature list
function renderHistoryTable(history) {
    if (!history || history.length === 0) {
        el.dbHashesContainer.classList.add('hidden');
        el.dbHashesBody.innerHTML = '';
        return;
    }
    
    el.dbHashesContainer.classList.remove('hidden');
    
    let html = '';
    // Reverse display (newest first)
    for (let i = history.length - 1; i >= 0; i--) {
        const record = history[i];
        const displayHash = `${record.hash.substring(0, 18)}...${record.hash.substring(46)}`;
        html += `
            <tr>
                <td>${record.salt.substring(0, 16)}</td>
                <td title="${record.hash}">${displayHash}</td>
            </tr>
        `;
    }
    
    el.dbHashesBody.innerHTML = html;
}

// Call server to check if password has been reused
async function checkServerPasswordHistory(pwd) {
    try {
        const response = await fetch('/api/user/check-reuse', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ password: pwd })
        });
        
        if (response.ok) {
            const data = await response.json();
            if (data.reused) {
                el.dbResultMsg.innerHTML = `❌ <strong>Reused Password Policy Failure:</strong> Matches a previously stored key signature in the database.`;
                el.dbResultMsg.className = "alert-box alert-danger";
                el.btnSaveDb.setAttribute('disabled', 'true');
            } else {
                el.dbResultMsg.innerText = "✅ No match. Free to use.";
                el.dbResultMsg.className = "alert-box alert-success";
                el.btnSaveDb.removeAttribute('disabled');
            }
        }
    } catch (e) {
        console.error("Server reuse check failed", e);
    }
}

// Save/Commit active password to history database (server-side PBKDF2 storage)
async function commitPasswordToHistory() {
    const pwd = el.pwdInput.value;
    if (!pwd) return;
    
    try {
        // Enforce complexity checklist client-side before sending
        const validations = evaluateChecklistRules(pwd);
        let checklistPassedCount = 0;
        for (const key in validations) {
            if (validations[key] === true) checklistPassedCount++;
        }
        if (checklistPassedCount < 6) {
            el.dbResultMsg.innerHTML = `❌ <strong>Policy Failure:</strong> Password must pass at least 6 checklist guidelines before commit.`;
            el.dbResultMsg.className = "alert-box alert-danger";
            return;
        }
        
        const response = await fetch('/api/user/change-password', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ new_password: pwd })
        });
        
        const result = await response.json();
        
        if (!response.ok) {
            el.dbResultMsg.innerHTML = `❌ <strong>Policy Failure:</strong> ${result.error || "Failed to commit."}`;
            el.dbResultMsg.className = "alert-box alert-danger";
            return;
        }
        
        // Success
        el.dbResultMsg.innerText = "✅ Successfully committed new salted signature to SQLite!";
        el.dbResultMsg.className = "alert-box alert-success";
        el.btnSaveDb.setAttribute('disabled', 'true');
        
        await loadUserHistoryData();
        await analyzePassword();
        
    } catch (err) {
        console.error("History commit failed", err);
        el.dbResultMsg.innerText = "❌ Network connection failed.";
        el.dbResultMsg.className = "alert-box alert-danger";
    }
}

el.btnSaveDb.addEventListener('click', commitPasswordToHistory);


// 5. Alternatives Generator Panel switching & operations

el.tabGenChar.addEventListener('click', () => {
    el.tabGenChar.classList.add('active');
    el.tabGenPhrase.classList.remove('active');
    el.panelGenChar.classList.remove('hidden');
    el.panelGenPhrase.classList.add('hidden');
});

el.tabGenPhrase.addEventListener('click', () => {
    el.tabGenChar.classList.remove('active');
    el.tabGenPhrase.classList.add('active');
    el.panelGenChar.classList.add('hidden');
    el.panelGenPhrase.classList.remove('hidden');
});

el.sliderLength.addEventListener('input', () => {
    el.lengthVal.innerText = el.sliderLength.value;
});

el.sliderWords.addEventListener('input', () => {
    el.wordsVal.innerText = el.sliderWords.value;
});

el.btnGenerate.addEventListener('click', generateAlternative);

function generateAlternative() {
    const isCharMode = el.tabGenChar.classList.contains('active');
    let generatedPassword = "";
    let entropyBits = 0;
    
    if (isCharMode) {
        const length = parseInt(el.sliderLength.value, 10);
        
        let pool = "";
        let charsetsIncluded = 0;
        
        if (el.optLower.checked) { pool += "abcdefghijklmnopqrstuvwxyz"; charsetsIncluded += 26; }
        if (el.optUpper.checked) { pool += "ABCDEFGHIJKLMNOPQRSTUVWXYZ"; charsetsIncluded += 26; }
        if (el.optNumber.checked) { pool += "0123456789"; charsetsIncluded += 10; }
        if (el.optSpecial.checked) { pool += specialCharsSet; charsetsIncluded += 33; }
        
        if (pool === "") {
            pool = "abcdefghijklmnopqrstuvwxyz";
            charsetsIncluded = 26;
            el.optLower.checked = true;
        }
        
        for (let i = 0; i < length; i++) {
            const index = getSecureRandomInt(0, pool.length);
            generatedPassword += pool[index];
        }
        
        entropyBits = length * Math.log2(charsetsIncluded);
        
    } else {
        const wordCount = parseInt(el.sliderWords.value, 10);
        const separator = el.selectSeparator.value;
        const doCapitalize = el.optCapitalize.checked;
        const appendNumber = el.optAddNumber.checked;
        
        const chosenWords = [];
        for (let i = 0; i < wordCount; i++) {
            const wordIdx = getSecureRandomInt(0, wordlist.length);
            let word = wordlist[wordIdx];
            if (doCapitalize) {
                word = word.charAt(0).toUpperCase() + word.slice(1);
            }
            chosenWords.push(word);
        }
        
        generatedPassword = chosenWords.join(separator);
        
        if (appendNumber) {
            const num = getSecureRandomInt(10, 100);
            generatedPassword += separator + num;
        }
        
        const wordlistSize = wordlist.length;
        let combinations = Math.pow(wordlistSize, wordCount);
        if (appendNumber) {
            combinations *= 90;
        }
        entropyBits = Math.log2(combinations);
    }
    
    el.generatedPasswordDisplay.innerText = generatedPassword;
    el.generatedEntropy.innerText = `Entropy: ${entropyBits.toFixed(1)} bits`;
    el.generatorOutputContainer.classList.remove('hidden');
}

el.btnCopyGenerated.addEventListener('click', () => {
    const textToCopy = el.generatedPasswordDisplay.innerText;
    if (textToCopy === "--") return;
    
    navigator.clipboard.writeText(textToCopy).then(() => {
        el.copyTooltip.innerText = "Copied!";
        el.copyTooltip.style.opacity = 1;
        setTimeout(() => {
            el.copyTooltip.style.opacity = 0;
            setTimeout(() => { el.copyTooltip.innerText = "Copy"; }, 200);
        }, 1500);
    }).catch(err => {
        console.error("Clipboard copy failed", err);
    });
});

el.btnApplyGenerated.addEventListener('click', () => {
    const textToApply = el.generatedPasswordDisplay.innerText;
    if (textToApply === "--") return;
    
    el.pwdInput.value = textToApply;
    analyzePassword();
    
    el.pwdInput.focus();
    el.pwdInput.scrollIntoView({ behavior: 'smooth', block: 'center' });
});

// 6. Cryptography Academy Tabs controller
const academyTabBtns = document.querySelectorAll('.academy-tab-btn');
const academyTabContents = document.querySelectorAll('.academy-tab-content');

academyTabBtns.forEach(btn => {
    btn.addEventListener('click', () => {
        academyTabBtns.forEach(b => b.classList.remove('active'));
        academyTabContents.forEach(c => c.classList.add('hidden'));
        
        btn.classList.add('active');
        const targetTabId = btn.getAttribute('data-tab');
        document.getElementById(targetTabId).classList.remove('hidden');
    });
});

// --- Initialization ---
window.addEventListener('DOMContentLoaded', () => {
    checkAuthSession();
    resetEvaluatorUI();
});
