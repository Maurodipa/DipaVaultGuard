const DRIVE_CONNECTED_KEY = 'dipavaultguard-drive-connected';
const DRIVE_EMAIL_KEY = 'dipavaultguard-drive-email';
const DRIVE_LAST_SYNC_KEY = 'dipavaultguard-last-sync';
const REQUIRED_DRIVE_SCOPE = 'https://www.googleapis.com/auth/drive.appdata';

export class GoogleDriveClient {
  constructor(clientId) {
    this.clientId = clientId;
    this.tokenClient = null;
    this.accessToken = null;
    this.tokenExpiresAt = 0;
    this.userInfo = null;
    const savedLastSync = localStorage.getItem(DRIVE_LAST_SYNC_KEY);
    this.lastSyncTime = savedLastSync ? new Date(savedLastSync) : null;
    if (this.lastSyncTime && isNaN(this.lastSyncTime.getTime())) {
      this.lastSyncTime = null;
    }
    this.initialized = false;
    this._resolveAuth = null;
    this._rejectAuth = null;
    this._fetchUserInfoOnAuth = false;
    this._authTimeoutId = null;
    this._proactiveRefreshTimerId = null;
    this._refreshPromise = null;
    this._interactiveAuthPromise = null;
  }

  _clearPendingAuthCallbacks() {
    if (this._authTimeoutId) {
      clearTimeout(this._authTimeoutId);
      this._authTimeoutId = null;
    }
    this._resolveAuth = null;
    this._rejectAuth = null;
  }

  _clearProactiveRefreshTimer() {
    if (this._proactiveRefreshTimerId) {
      clearTimeout(this._proactiveRefreshTimerId);
      this._proactiveRefreshTimerId = null;
    }
  }

  _scheduleProactiveRefresh(expiresInSec) {
    this._clearProactiveRefreshTimer();
    const delayMs = Math.max(30000, (expiresInSec - 180) * 1000);
    this._proactiveRefreshTimerId = setTimeout(() => {
      if (this.wasPreviouslyConnected() && document.visibilityState === 'visible' && navigator.onLine) {
        this.silentRefresh().catch(() => {});
      }
    }, delayMs);
  }

  _markSynced() {
    this.lastSyncTime = new Date();
    localStorage.setItem(DRIVE_LAST_SYNC_KEY, this.lastSyncTime.toISOString());
  }

  invalidateToken() {
    this._clearProactiveRefreshTimer();
    this.accessToken = null;
    this.tokenExpiresAt = 0;
  }

  init() {
    if (!this.clientId) return false;
    try {
      if (typeof google === 'undefined' || !google.accounts || !google.accounts.oauth2) {
        return false;
      }
      this.tokenClient = google.accounts.oauth2.initTokenClient({
        client_id: this.clientId,
        scope: `${REQUIRED_DRIVE_SCOPE} https://www.googleapis.com/auth/userinfo.profile https://www.googleapis.com/auth/userinfo.email`,
        callback: async (tokenResponse) => {
          const resolveAuth = this._resolveAuth;
          const rejectAuth = this._rejectAuth;
          const shouldFetchUser = this._fetchUserInfoOnAuth;
          this._clearPendingAuthCallbacks();

          if (tokenResponse && tokenResponse.access_token) {
            // Verifica che l'utente abbia effettivamente concesso lo scope appDataFolder
            if (typeof google.accounts.oauth2.hasGrantedAllScopes === 'function') {
              const granted = google.accounts.oauth2.hasGrantedAllScopes(tokenResponse, REQUIRED_DRIVE_SCOPE);
              if (!granted) {
                this.invalidateToken();
                if (rejectAuth) {
                  rejectAuth(new Error("Permesso di accesso ai dati dell'app su Google Drive non concesso."));
                }
                return;
              }
            }

            const expiresInSec = Number(tokenResponse.expires_in) || 3600;
            // Margine di sicurezza di 60 secondi prima della scadenza reale
            this.accessToken = tokenResponse.access_token;
            this.tokenExpiresAt = Date.now() + Math.max(30, expiresInSec - 60) * 1000;
            localStorage.setItem(DRIVE_CONNECTED_KEY, 'true');
            this._scheduleProactiveRefresh(expiresInSec);

            if (resolveAuth) {
              if (shouldFetchUser) {
                try {
                  await this._fetchUserInfoWithCurrentToken();
                } catch (e) {
                  console.warn("Recupero email utente Drive non riuscito (non bloccante):", e);
                }
              }
              resolveAuth(this.accessToken);
            }
          } else {
            const errDesc = tokenResponse?.error_description || tokenResponse?.error || "Autenticazione/Refresh fallito";
            if (rejectAuth) {
              rejectAuth(new Error(errDesc));
            }
          }
        },
        error_callback: (err) => {
          const rejectAuth = this._rejectAuth;
          this._clearPendingAuthCallbacks();
          if (rejectAuth) {
            const type = err?.type || '';
            let msg = err?.message || "Autenticazione Google annullata o bloccata.";
            if (type === 'popup_closed') {
              msg = "Finestra di accesso Google chiusa prima di completare.";
            } else if (type === 'popup_failed_to_open') {
              msg = "Popup di accesso Google bloccato dal browser.";
            }
            rejectAuth(new Error(msg));
          }
        }
      });
      this.initialized = true;
      return true;
    } catch (e) {
      console.error("Google Identity Services not loaded yet", e);
      return false;
    }
  }

  async _waitForTokenClient(timeoutMs = 5000) {
    if (this.tokenClient) return true;
    if (this.init()) return true;
    const start = Date.now();
    return new Promise((resolve) => {
      const check = () => {
        if (this.init()) {
          resolve(true);
          return;
        }
        if (Date.now() - start >= timeoutMs) {
          resolve(false);
          return;
        }
        setTimeout(check, 150);
      };
      setTimeout(check, 150);
    });
  }

  authenticate() {
    if (!this.tokenClient) {
      this.init();
    }

    const promise = new Promise((resolve, reject) => {
      if (!this.tokenClient) {
        reject(new Error("Google Identity Services non ancora pronto. Attendi qualche secondo e riprova."));
        return;
      }

      // Annulla eventuale timeout di un silentRefresh precedente per non far scattare
      // un rifiuto spurio mentre il popup interattivo è aperto.
      this._clearPendingAuthCallbacks();

      this._resolveAuth = resolve;
      this._rejectAuth = reject;
      this._fetchUserInfoOnAuth = true;

      const email = localStorage.getItem(DRIVE_EMAIL_KEY);
      if (email && this.wasPreviouslyConnected()) {
        this.tokenClient.requestAccessToken({
          prompt: '',
          login_hint: email
        });
      } else {
        this.tokenClient.requestAccessToken({
          prompt: 'select_account'
        });
      }
    });

    this._interactiveAuthPromise = promise;
    const clearInteractive = () => {
      if (this._interactiveAuthPromise === promise) {
        this._interactiveAuthPromise = null;
      }
    };
    promise.then(clearInteractive, clearInteractive);
    return promise;
  }

  isRefreshing() {
    return !!(this._refreshPromise || this._interactiveAuthPromise);
  }

  async silentRefresh() {
    // Se l'utente ha già un popup di autenticazione aperto, non sovrascrivere le callback
    // ma attendi quel flusso invece di interromperlo.
    if (this._interactiveAuthPromise) {
      return this._interactiveAuthPromise;
    }
    if (this._refreshPromise) {
      return this._refreshPromise;
    }

    this._refreshPromise = (async () => {
      const ready = await this._waitForTokenClient(6000);
      if (!ready || !this.tokenClient) {
        throw new Error("Google Identity Services non inizializzato");
      }

      return await new Promise((resolve, reject) => {
        this._clearPendingAuthCallbacks();

        this._resolveAuth = resolve;
        this._rejectAuth = reject;
        this._fetchUserInfoOnAuth = false;

        const email = localStorage.getItem(DRIVE_EMAIL_KEY);
        const opts = { prompt: 'none' };
        if (email) {
          opts.login_hint = email;
        }
        this.tokenClient.requestAccessToken(opts);

        this._authTimeoutId = setTimeout(() => {
          if (this._rejectAuth) {
            const rej = this._rejectAuth;
            this._clearPendingAuthCallbacks();
            rej(new Error("Timeout silentRefresh"));
          }
        }, 8000);
      });
    })();

    try {
      return await this._refreshPromise;
    } finally {
      this._refreshPromise = null;
    }
  }

  signOut() {
    if (this.accessToken && typeof google !== 'undefined' && google.accounts?.oauth2) {
      try {
        google.accounts.oauth2.revoke(this.accessToken, () => {});
      } catch (e) {}
    }
    this.invalidateToken();
    this.userInfo = null;
    this.lastSyncTime = null;
    localStorage.removeItem(DRIVE_CONNECTED_KEY);
    localStorage.removeItem(DRIVE_EMAIL_KEY);
    localStorage.removeItem(DRIVE_LAST_SYNC_KEY);
  }

  // Vero SOLO se c'è un access token in memoria e non è ancora scaduto.
  hasActiveToken() {
    if (!this.accessToken) return false;
    if (this.tokenExpiresAt && Date.now() >= this.tokenExpiresAt) {
      this.invalidateToken();
      return false;
    }
    return true;
  }

  // Vero se l'utente aveva già collegato Google Drive in passato su questo browser.
  wasPreviouslyConnected() {
    return localStorage.getItem(DRIVE_CONNECTED_KEY) === 'true' || !!localStorage.getItem(DRIVE_EMAIL_KEY);
  }

  // Restituisce lo stato REALE di autenticazione (token attivo e non scaduto).
  // Non usa più il flag di localStorage per fingere di essere connesso quando il token manca.
  isConnected() {
    return this.hasActiveToken();
  }

  isAuthenticated() {
    return this.hasActiveToken();
  }

  async ensureValidToken() {
    if (this.hasActiveToken()) return this.accessToken;
    if (this.wasPreviouslyConnected()) {
      try {
        await this.silentRefresh();
        if (this.hasActiveToken()) return this.accessToken;
      } catch (e) {
        console.warn("silentRefresh fallito:", e);
      }
    }
    const err = new Error("Riconnessione automatica a Google Drive non riuscita: è necessaria una riconnessione manuale.");
    err.code = 'AUTH_EXPIRED';
    throw err;
  }

  async _fetchWithAuth(url, options = {}, defaultErrorMsg = "Errore di comunicazione con Google Drive") {
    await this.ensureValidToken();

    const buildHeaders = () => ({
      ...(options.headers || {}),
      Authorization: `Bearer ${this.accessToken}`
    });

    let response = await fetch(url, { ...options, headers: buildHeaders() });

    // Se Google risponde 401 (token scaduto/revocato lato server), invalida il token,
    // tenta un singolo rinnovo silenzioso e riprova una volta in modo trasparente.
    if (response.status === 401) {
      this.invalidateToken();
      try {
        await this.silentRefresh();
      } catch (refreshErr) {
        const authErr = new Error("Riconnessione automatica a Google Drive non riuscita: è necessaria una riconnessione manuale.");
        authErr.code = 'AUTH_EXPIRED';
        throw authErr;
      }
      response = await fetch(url, { ...options, headers: buildHeaders() });
      if (response.status === 401) {
        this.invalidateToken();
        const authErr = new Error("Riconnessione automatica a Google Drive non riuscita: è necessaria una riconnessione manuale.");
        authErr.code = 'AUTH_EXPIRED';
        throw authErr;
      }
    }

    if (!response.ok) {
      let detail = '';
      try {
        const errData = await response.json();
        detail = errData?.error?.message || errData?.error_description || '';
      } catch (_) {}
      if (response.status === 403 && detail.toLowerCase().includes('insufficient')) {
        this.invalidateToken();
      }
      const suffix = detail ? ` (${response.status}: ${detail})` : ` (HTTP ${response.status})`;
      throw new Error(`${defaultErrorMsg}${suffix}`);
    }

    return response;
  }

  async _fetchUserInfoWithCurrentToken() {
    if (!this.accessToken) throw new Error("Non autenticato");
    const response = await fetch('https://www.googleapis.com/oauth2/v3/userinfo', {
      headers: { Authorization: `Bearer ${this.accessToken}` }
    });
    if (!response.ok) throw new Error(`Impossibile recuperare info utente (HTTP ${response.status})`);
    this.userInfo = await response.json();
    if (this.userInfo && this.userInfo.email) {
      localStorage.setItem(DRIVE_EMAIL_KEY, this.userInfo.email);
    }
    return this.userInfo;
  }

  async getUserInfo() {
    const response = await this._fetchWithAuth(
      'https://www.googleapis.com/oauth2/v3/userinfo',
      {},
      "Impossibile recuperare info utente"
    );
    this.userInfo = await response.json();
    if (this.userInfo && this.userInfo.email) {
      localStorage.setItem(DRIVE_EMAIL_KEY, this.userInfo.email);
    }
    return this.userInfo;
  }

  async findVaultFile(fileName = 'dipavault.bin') {
    // Cerca il file con il nome specificato o con i nomi alternativi usati dalle varie versioni
    const query = encodeURIComponent(`(name='${fileName}' or name='dipavaultguard.enc' or name='dipavault.enc') and 'appDataFolder' in parents and trashed=false`);
    const response = await this._fetchWithAuth(
      `https://www.googleapis.com/drive/v3/files?q=${query}&spaces=appDataFolder&orderBy=modifiedTime%20desc&fields=files(id,name,modifiedTime)`,
      {},
      "Errore durante la ricerca del file su Google Drive"
    );

    const data = await response.json();
    if (data.files && data.files.length > 0) {
      return data.files[0];
    }
    return null;
  }

  async createVaultFile(data, fileName = 'dipavault.bin') {
    const metadata = {
      name: fileName,
      parents: ['appDataFolder']
    };

    const form = new FormData();
    form.append('metadata', new Blob([JSON.stringify(metadata)], { type: 'application/json' }));
    form.append('file', new Blob([data], { type: 'application/octet-stream' }));

    const response = await this._fetchWithAuth(
      'https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id,name,modifiedTime',
      { method: 'POST', body: form },
      "Errore durante la creazione del file su Google Drive"
    );

    this._markSynced();
    return await response.json();
  }

  async readVaultFile(fileId) {
    const response = await this._fetchWithAuth(
      `https://www.googleapis.com/drive/v3/files/${fileId}?alt=media`,
      {},
      "Errore durante la lettura del file da Google Drive"
    );

    const buffer = await response.arrayBuffer();
    this._markSynced();
    return new Uint8Array(buffer);
  }

  async updateVaultFile(fileId, data) {
    const response = await this._fetchWithAuth(
      `https://www.googleapis.com/upload/drive/v3/files/${fileId}?uploadType=media&fields=id,name,modifiedTime`,
      {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/octet-stream' },
        body: data
      },
      "Errore durante l'aggiornamento del file su Google Drive"
    );

    this._markSynced();
    return await response.json();
  }

  getLastSyncTime() {
    return this.lastSyncTime;
  }

  // --- File di configurazione OTP via email ---
  // Piccolo file JSON NON cifrato in appDataFolder (separato dal vault vero e proprio), usato
  // per rendere il requisito "serve l'OTP via email" una proprietà del vault stesso, non solo
  // di questo dispositivo. Senza questo, ripristinare il vault su un dispositivo/browser dove
  // non è mai stata configurata la biometria/TOTP/email permetterebbe di entrare con la sola
  // password, perché localmente non ci sarebbe nulla da controllare.
  // Contiene Service ID/Template ID/Public Key di EmailJS e l'email destinatario: valori
  // pensati per essere lato client nel modello di EmailJS (non sono segreti come una password),
  // ma chiunque avesse accesso al tuo Google Drive potrebbe comunque vederli.
  async findOtpConfigFile(fileName = 'dipavault-otp-config.json') {
    const query = encodeURIComponent(`name='${fileName}' and 'appDataFolder' in parents and trashed=false`);
    const response = await this._fetchWithAuth(
      `https://www.googleapis.com/drive/v3/files?q=${query}&spaces=appDataFolder&fields=files(id,name,modifiedTime)`,
      {},
      "Errore durante la ricerca della configurazione OTP su Drive"
    );

    const data = await response.json();
    if (data.files && data.files.length > 0) {
      return data.files[0];
    }
    return null;
  }

  async readOtpConfigFile(fileId) {
    const response = await this._fetchWithAuth(
      `https://www.googleapis.com/drive/v3/files/${fileId}?alt=media`,
      {},
      "Errore durante la lettura della configurazione OTP su Drive"
    );

    return await response.json();
  }

  // Crea o aggiorna il file, a seconda che esista già o meno.
  async saveOtpConfigFile(config, fileName = 'dipavault-otp-config.json') {
    const existing = await this.findOtpConfigFile(fileName);
    const body = JSON.stringify(config);

    if (existing) {
      const response = await this._fetchWithAuth(
        `https://www.googleapis.com/upload/drive/v3/files/${existing.id}?uploadType=media&fields=id,name,modifiedTime`,
        {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body
        },
        "Errore durante l'aggiornamento della configurazione OTP su Drive"
      );
      return await response.json();
    }

    const metadata = { name: fileName, parents: ['appDataFolder'] };
    const form = new FormData();
    form.append('metadata', new Blob([JSON.stringify(metadata)], { type: 'application/json' }));
    form.append('file', new Blob([body], { type: 'application/json' }));

    const response = await this._fetchWithAuth(
      'https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id,name,modifiedTime',
      { method: 'POST', body: form },
      "Errore durante la creazione della configurazione OTP su Drive"
    );
    return await response.json();
  }
}
