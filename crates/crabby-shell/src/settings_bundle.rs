//! Settings / Control Panel completion bundle (chief next-phase,
//! 2026-12-17): the cross-cutting layer the 16 core categories and
//! 19 extension pages were missing.
//!
//! - **i18n**: category + chrome labels in en/es/fr/de/pt, selected
//!   from the stored `time.language` value; unknown languages fall
//!   back to English honestly (row bodies remain English until the
//!   per-module catalogues land — see docs/TESTING_BACKLOG.md).
//! - **Export / import / reset-all**: bounded, validated, sensitive
//!   keys redacted on export and refused on import, preview diff
//!   before any import write, ext overrides included in reset-all.
//! - **Change history**: bounded local append log beside the
//!   settings file (0600 on unix), values redacted for sensitive
//!   ids, corrupt lines skipped on read.
//! - **Control Panel activation**: maps applet launch plans to a
//!   Settings category / sibling program / honest refusal, and
//!   persists favourites+recent via the applet `UserState` format.
//!
//! Pure Rust, no new dependencies, no telemetry. The
//! effectful corner is import-apply follow-through:
//! `resync_imported_applets` drives the existing applet
//! backend sync (and its allowlisted host executors, through a
//! caller-supplied runner) so imported `ext.*` values reach
//! backend/consumer state exactly like a confirmed row write
//! or a reset/clear resync does, and `run_import_system_batch`
//! runs the batch engine over the core/host surfaces an
//! import touched, so core values reach the system instead
//! of only the document.

use std::path::PathBuf;

use foundation::{Config, ConfigValue};

use crate::settings::{self, Category};
use crate::settings_applet_backends::{self, BackendRoots};
use crate::settings_backends::CommandRunner;
use crate::settings_control_applets::{self as applets, LaunchKind};
use crate::settings_personalization::OsKind;

/// Owed verification, named in every bundle report:
/// real-hardware settings-bundle smoke on Windows/macOS/Linux
/// (export/import/reset, applet resync, system batch, history).
/// Owner: chief/hardware. Not claimed done. The full shell
/// suite uncontended is likewise still owed.
pub const TESTING_BACKLOG_OWED: &str = "real-hardware settings-bundle smoke \
    Windows/macOS/Linux owner chief/hardware not claimed done; \
    full shell suite uncontended owed";

/// A stored identity (config key, applet/page/module slug,
/// language id, history id) is short; anything past this is
/// judged by length before any scan or clone, and restrictive
/// judgements fail closed over budget rather than claiming a
/// flood spelling is clean.
const MAX_IDENTITY_BYTES: usize = 4096;
const MAX_KEY_BYTES: usize = 256;
const MAX_CHANGED_KEYS: usize = 4096;
const MAX_DETAIL_CHARS: usize = 256;

/// Unicode general category Cf (format) characters, by range.
/// Note: these invisible/combining tables are pinned to the
/// Unicode version current when written; on a Unicode bump,
/// re-check the Cf/default-ignorable and combining-mark ranges
/// for newly assigned code points. Key folding below also drops
/// every unmapped character, so a newly assigned mark still
/// cannot respell a restrictive key past the fold.
pub fn is_format_char(c: char) -> bool {
    matches!(c,
        '\u{00ad}'
        | '\u{0600}'..='\u{0605}'
        | '\u{061c}'
        | '\u{06dd}'
        | '\u{070f}'
        | '\u{0890}'..='\u{0891}'
        | '\u{08e2}'
        | '\u{180e}'
        | '\u{200b}'..='\u{200f}'
        | '\u{202a}'..='\u{202e}'
        | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{206f}'
        | '\u{feff}'
        | '\u{fff9}'..='\u{fffb}'
        | '\u{110bd}'
        | '\u{110cd}'
        | '\u{13430}'..='\u{1343f}'
        | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d182}'
        | '\u{e0001}'
        | '\u{e0020}'..='\u{e007f}'
    )
}

/// Whole invisible/default-ignorable class: Cf, variation
/// selectors, tags (whole U+E0000..=U+E0FFF block), alphanumeric
/// fillers (U+115F/U+1160/U+3164/U+FFA0), Braille blank U+2800,
/// Khmer inherent, grapheme joiner, unassigned Specials, and
/// Zl/Zp separators (U+2028/U+2029). This is the one shared
/// judgement for identity, config, serializer, render, Debug,
/// audit and executor surfaces in this file.
pub fn is_invisible_char(c: char) -> bool {
    is_format_char(c)
        || matches!(c,
            '\u{034f}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{2028}'..='\u{2029}'
            | '\u{2065}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fff8}' | '\u{fffc}'
            | '\u{e0000}'..='\u{e0fff}'
        )
}

/// Joiner material (invisible/format/control, tab/LF/CR
/// class included) in a judgement copy: a separator
/// between a key/marker and its value, but never an
/// authority terminator, so a joiner inside userinfo
/// cannot shield the secret after it. Literal, percent,
/// entity, and backslash-escape spellings judge alike;
/// the sentinel is mapped back to a space in any
/// redacted/rendered output and never emitted.
const JOINER_SENTINEL: char = '\u{f0009}';

fn is_joiner_char(c: char) -> bool {
    // Non-ASCII whitespace (NBSP, U+1680, U+2000..=U+200A,
    // U+202F, U+205F, U+3000) is joiner material, never an
    // authority terminator. Plain space stays the terminator.
    c.is_control() || is_invisible_char(c) || (c.is_whitespace() && c != ' ')
}

fn has_forbidden_text_char(text: &str) -> bool {
    text.chars().any(|c| c.is_control() || is_invisible_char(c))
}

/// Identity judgement: at least one visible alphanumeric in a
/// bounded window. Invisible-only or punctuation-only
/// identities are refused, never sanitized into a different
/// valid identity.
fn has_visible_alphanumeric(text: &str) -> bool {
    text.chars()
        .take(512)
        .any(|c| c.is_alphanumeric() && !is_invisible_char(c))
}

fn sanitize(s: &str, max_chars: usize) -> String {
    s.chars()
        .take(max_chars.saturating_mul(4).saturating_add(64))
        .filter(|c| !c.is_control() && !is_invisible_char(*c))
        .take(max_chars)
        .collect()
}

fn tail_hash(text: &str) -> u64 {
    let bytes = text.as_bytes();
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in bytes
        .iter()
        .take(256)
        .chain(bytes[bytes.len().saturating_sub(256)..].iter())
    {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// Render at most `max_chars` clean chars; overflow or altered
/// material keeps head, true byte length, and a tail hash so
/// distinct floods stay distinct. Benign in-cap text with no
/// control/invisible material is exact, padding included.
/// Every render is detail-judged first: a credential
/// assignment, bearer/basic value or URL userinfo anywhere in
/// the judged window redacts, whatever sink asked for the
/// render (history id, forged Debug key/module/program,
/// picker label, echo), while an identity key alone
/// (`account.password`, no value) and benign twins stay
/// exact. The overflow hash is taken over redacted material
/// only, never the raw tail.
fn bounded_render(text: &str, max_chars: usize) -> String {
    // Judged on the redacted window, not the truncated
    // render: a marker past the render cap must not let a
    // secret fragment inside the cap render exact.
    let (detail, marked) = bounded_detail_marked(text, max_chars);
    if marked {
        let count = detail.chars().count();
        return sanitize(&detail, count);
    }
    if text.len() <= max_chars.saturating_mul(4).saturating_add(128)
        && text.chars().take(max_chars + 1).count() <= max_chars
        && !has_forbidden_text_char(text)
    {
        return text.to_string();
    }
    let head = sanitize(text, max_chars);
    format!(
        "{head}...({} bytes, {:016x})",
        text.len(),
        redacted_overflow_hash(text, max_chars)
    )
}

/// Bound a hostile string before echoing it in a message/Debug.
pub fn bounded_echo(text: &str) -> String {
    bounded_render(text, 32)
}

fn bounded_debug_items<T>(items: &[T], render: impl Fn(&T) -> String) -> Vec<String> {
    let mut out: Vec<String> = items.iter().take(8).map(|i| render(i)).collect();
    if items.len() > 8 {
        out.push(format!("...({} total)", items.len()));
    }
    out
}

// ------------------------------------------------------------------ i18n

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    En,
    Es,
    Fr,
    De,
    Pt,
}

impl Lang {
    pub const ALL: [Lang; 5] = [Lang::En, Lang::Es, Lang::Fr, Lang::De, Lang::Pt];

    /// From a stored language id (`en-us`, `es`, `pt-br`, ...).
    /// Languages without a Settings catalogue yet map to English;
    /// `has_catalogue` says so honestly to callers that surface it.
    pub fn from_id(id: &str) -> Lang {
        match lang_head(id) {
            Some(head) if head.eq_ignore_ascii_case("es") => Lang::Es,
            Some(head) if head.eq_ignore_ascii_case("fr") => Lang::Fr,
            Some(head) if head.eq_ignore_ascii_case("de") => Lang::De,
            Some(head) if head.eq_ignore_ascii_case("pt") => Lang::Pt,
            _ => Lang::En,
        }
    }

    pub fn has_catalogue(id: &str) -> bool {
        lang_head(id).is_some_and(|head| {
            ["en", "es", "fr", "de", "pt"]
                .iter()
                .any(|known| head.eq_ignore_ascii_case(known))
        })
    }

    pub fn code(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::Es => "es",
            Lang::Fr => "fr",
            Lang::De => "de",
            Lang::Pt => "pt",
        }
    }
}

/// Primary language subtag, judged before any clone: a flood
/// head, or one carrying invisible/confusable material, never
/// matches a catalogue spelling (lookup is exact ASCII,
/// case aside, and never sanitized into a different language).
fn lang_head(id: &str) -> Option<&str> {
    if id.len() > 64 {
        return None;
    }
    let head = id.split(['-', '_']).next().unwrap_or("");
    if head.is_empty() || head.len() > 16 || !head.chars().all(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    Some(head)
}

/// Sidebar category label. Index order matches `Category::ALL`.
pub fn category_label(cat: Category, lang: Lang) -> &'static str {
    const ES: [&str; 16] = [
        "Pantalla",
        "Sonido",
        "Red",
        "Energía",
        "Almacenamiento",
        "Bluetooth",
        "Impresoras",
        "Aplicaciones predeterminadas",
        "Inicio",
        "Personalización",
        "Juegos",
        "Usuarios",
        "Hora e idioma",
        "Actualización",
        "Privacidad",
        "Accesibilidad",
    ];
    const FR: [&str; 16] = [
        "Affichage",
        "Son",
        "Réseau",
        "Alimentation",
        "Stockage",
        "Bluetooth",
        "Imprimantes",
        "Applications par défaut",
        "Démarrage",
        "Personnalisation",
        "Jeux",
        "Utilisateurs",
        "Heure et langue",
        "Mise à jour",
        "Confidentialité",
        "Accessibilité",
    ];
    const DE: [&str; 16] = [
        "Anzeige",
        "Sound",
        "Netzwerk",
        "Energie",
        "Speicher",
        "Bluetooth",
        "Drucker",
        "Standard-Apps",
        "Autostart",
        "Personalisierung",
        "Gaming",
        "Benutzer",
        "Zeit und Sprache",
        "Update",
        "Datenschutz",
        "Barrierefreiheit",
    ];
    const PT: [&str; 16] = [
        "Tela",
        "Som",
        "Rede",
        "Energia",
        "Armazenamento",
        "Bluetooth",
        "Impressoras",
        "Aplicativos padrão",
        "Inicialização",
        "Personalização",
        "Jogos",
        "Usuários",
        "Hora e idioma",
        "Atualização",
        "Privacidade",
        "Acessibilidade",
    ];
    let i = Category::ALL.iter().position(|c| *c == cat).unwrap_or(0);
    match lang {
        Lang::En => cat.label(),
        Lang::Es => ES[i],
        Lang::Fr => FR[i],
        Lang::De => DE[i],
        Lang::Pt => PT[i],
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chrome {
    SearchPlaceholder,
    NoResults,
    Results,
    SettingsCount,
    StoredOverride,
    ControlPanel,
    ExportDone,
    HistoryTitle,
    ApplyToHost,
    ApplyDefaultsToHost,
    ApplyStartupToHost,
    UninstallSelectedApp,
    CleanupNow,
    // Shell surfaces (shell-next10): Start / tray / notifications.
    Pinned,
    Recommended,
    AllApps,
    Folder,
    PinToStart,
    UnpinFromStart,
    Dismiss,
    NeverRecommend,
    SnoozeOneHour,
    TrayOverflow,
    ShowOnTaskbar,
    MoveToOverflow,
    DoNotDisturb,
    // Shell-next11: folder rename, letter jump, notification
    // search, desktop icons, lock policy, agenda.
    RenameFolder,
    Ungroup,
    Close,
    JumpToLetter,
    SearchNotifications,
    NoNotificationsMatch,
    ClearAll,
    DesktopIcons,
    AutoArrange,
    SnapToGrid,
    SortByName,
    LockPolicy,
    Agenda,
    NextEvent,
    NoEventsToday,
}

pub fn chrome(key: Chrome, lang: Lang) -> &'static str {
    use Chrome::*;
    let row: [&str; 5] = match key {
        SearchPlaceholder => [
            "Search settings...",
            "Buscar configuración...",
            "Rechercher des paramètres...",
            "Einstellungen suchen...",
            "Pesquisar configurações...",
        ],
        NoResults => [
            "No settings match your search.",
            "Ningún ajuste coincide con tu búsqueda.",
            "Aucun paramètre ne correspond à votre recherche.",
            "Keine Einstellungen entsprechen der Suche.",
            "Nenhuma configuração corresponde à pesquisa.",
        ],
        Results => [
            "results",
            "resultados",
            "résultats",
            "Ergebnisse",
            "resultados",
        ],
        SettingsCount => [
            "settings",
            "ajustes",
            "paramètres",
            "Einstellungen",
            "configurações",
        ],
        StoredOverride => [
            "stored override",
            "valor guardado",
            "valeur enregistrée",
            "gespeicherter Wert",
            "valor armazenado",
        ],
        ControlPanel => [
            "Control Panel",
            "Panel de control",
            "Panneau de configuration",
            "Systemsteuerung",
            "Painel de Controle",
        ],
        ExportDone => [
            "Settings exported (sensitive values redacted)",
            "Configuración exportada (valores sensibles ocultos)",
            "Paramètres exportés (valeurs sensibles masquées)",
            "Einstellungen exportiert (sensible Werte ausgeblendet)",
            "Configurações exportadas (valores sensíveis ocultos)",
        ],
        HistoryTitle => [
            "Recent changes",
            "Cambios recientes",
            "Modifications récentes",
            "Letzte Änderungen",
            "Alterações recentes",
        ],
        ApplyToHost => [
            "Apply to host now",
            "Aplicar al sistema ahora",
            "Appliquer au système maintenant",
            "Jetzt auf dem System anwenden",
            "Aplicar ao sistema agora",
        ],
        ApplyDefaultsToHost => [
            "Apply default apps to host",
            "Aplicar aplicaciones predeterminadas al sistema",
            "Appliquer les applications par défaut au système",
            "Standard-Apps auf dem System anwenden",
            "Aplicar aplicativos padrão ao sistema",
        ],
        ApplyStartupToHost => [
            "Apply startup apps to host",
            "Aplicar aplicaciones de inicio al sistema",
            "Appliquer les applications de démarrage au système",
            "Autostart-Apps auf dem System anwenden",
            "Aplicar aplicativos de inicialização ao sistema",
        ],
        UninstallSelectedApp => [
            "Uninstall selected app",
            "Desinstalar la aplicación seleccionada",
            "Désinstaller l'application sélectionnée",
            "Ausgewählte App deinstallieren",
            "Desinstalar o aplicativo selecionado",
        ],
        CleanupNow => [
            "Clean up now",
            "Limpiar ahora",
            "Nettoyer maintenant",
            "Jetzt bereinigen",
            "Limpar agora",
        ],

        Pinned => ["Pinned", "Ancladas", "Épinglées", "Angeheftet", "Fixados"],
        Recommended => [
            "Recommended",
            "Recomendadas",
            "Recommandées",
            "Empfohlen",
            "Recomendados",
        ],
        AllApps => [
            "All apps",
            "Todas las aplicaciones",
            "Toutes les applications",
            "Alle Apps",
            "Todos os aplicativos",
        ],
        Folder => ["Folder", "Carpeta", "Dossier", "Ordner", "Pasta"],
        PinToStart => [
            "Pin to Start",
            "Anclar a Inicio",
            "Épingler au menu Démarrer",
            "An Start anheften",
            "Fixar no Iniciar",
        ],
        UnpinFromStart => [
            "Unpin from Start",
            "Desanclar de Inicio",
            "Désépingler du menu Démarrer",
            "Von Start lösen",
            "Desafixar do Iniciar",
        ],
        Dismiss => ["Dismiss", "Descartar", "Ignorer", "Verwerfen", "Dispensar"],
        NeverRecommend => [
            "Never recommend",
            "No recomendar nunca",
            "Ne jamais recommander",
            "Nie empfehlen",
            "Nunca recomendar",
        ],
        SnoozeOneHour => [
            "Remind in 1 hour",
            "Recordar en 1 hora",
            "Rappeler dans 1 heure",
            "In 1 Stunde erinnern",
            "Lembrar em 1 hora",
        ],
        TrayOverflow => [
            "Tray overflow",
            "Desbordamiento de la bandeja",
            "Débordement de la zone de notification",
            "Infobereich-Überlauf",
            "Estouro da bandeja",
        ],
        ShowOnTaskbar => [
            "Show on taskbar",
            "Mostrar en la barra de tareas",
            "Afficher dans la barre des tâches",
            "Auf der Taskleiste anzeigen",
            "Mostrar na barra de tarefas",
        ],
        MoveToOverflow => [
            "Move to overflow",
            "Mover al desbordamiento",
            "Déplacer vers le débordement",
            "In den Überlauf verschieben",
            "Mover para o estouro",
        ],
        DoNotDisturb => [
            "Do not disturb",
            "No molestar",
            "Ne pas déranger",
            "Nicht stören",
            "Não perturbe",
        ],
        RenameFolder => [
            "Rename folder",
            "Renombrar carpeta",
            "Renommer le dossier",
            "Ordner umbenennen",
            "Renomear pasta",
        ],
        Ungroup => [
            "Ungroup",
            "Desagrupar",
            "Dissocier",
            "Gruppierung aufheben",
            "Desagrupar",
        ],
        Close => ["Close", "Cerrar", "Fermer", "Schließen", "Fechar"],
        JumpToLetter => [
            "Jump to letter",
            "Ir a la letra",
            "Aller à la lettre",
            "Zu Buchstabe springen",
            "Ir para a letra",
        ],
        SearchNotifications => [
            "Search notifications",
            "Buscar notificaciones",
            "Rechercher des notifications",
            "Benachrichtigungen suchen",
            "Pesquisar notificações",
        ],
        NoNotificationsMatch => [
            "No notifications match your search.",
            "Ninguna notificación coincide con tu búsqueda.",
            "Aucune notification ne correspond à votre recherche.",
            "Keine Benachrichtigungen entsprechen der Suche.",
            "Nenhuma notificação corresponde à pesquisa.",
        ],
        ClearAll => [
            "Clear all",
            "Borrar todo",
            "Tout effacer",
            "Alle löschen",
            "Limpar tudo",
        ],
        DesktopIcons => [
            "Desktop icons",
            "Iconos del escritorio",
            "Icônes du bureau",
            "Desktopsymbole",
            "Ícones da área de trabalho",
        ],
        AutoArrange => [
            "Auto-arrange icons",
            "Organizar iconos automáticamente",
            "Organiser les icônes automatiquement",
            "Symbole automatisch anordnen",
            "Organizar ícones automaticamente",
        ],
        SnapToGrid => [
            "Snap icons to grid",
            "Ajustar iconos a la cuadrícula",
            "Aligner les icônes sur la grille",
            "Symbole am Raster ausrichten",
            "Alinhar ícones à grade",
        ],
        SortByName => [
            "Sort by name",
            "Ordenar por nombre",
            "Trier par nom",
            "Nach Name sortieren",
            "Ordenar por nome",
        ],
        LockPolicy => [
            "Lock policy",
            "Política de bloqueo",
            "Stratégie de verrouillage",
            "Sperrrichtlinie",
            "Política de bloqueio",
        ],
        Agenda => ["Agenda", "Agenda", "Agenda", "Agenda", "Agenda"],
        NextEvent => [
            "Next event",
            "Próximo evento",
            "Prochain événement",
            "Nächster Termin",
            "Próximo evento",
        ],
        NoEventsToday => [
            "No events today.",
            "Sin eventos hoy.",
            "Aucun événement aujourd'hui.",
            "Heute keine Termine.",
            "Sem eventos hoje.",
        ],
    };
    row[match lang {
        Lang::En => 0,
        Lang::Es => 1,
        Lang::Fr => 2,
        Lang::De => 3,
        Lang::Pt => 4,
    }]
}

/// Accent/case folding for search: `energía` finds `Energia`,
/// `PANTALLA` finds `Pantalla`. Covers Latin-1 letters used by the
/// catalogue languages; other scripts pass through lowercased.
pub fn fold(s: &str) -> String {
    // Bounded before scan/clone: labels and queries are short,
    // and a flood fold keeps head plus length/tail-hash so two
    // distinct floods never fold to the same search identity.
    // In-cap text folds exactly as before.
    const MAX_FOLD_CHARS: usize = 4096;
    let truncated = s.chars().take(MAX_FOLD_CHARS + 1).count() > MAX_FOLD_CHARS;
    let mut out = String::with_capacity(s.len().min(MAX_FOLD_CHARS * 2));
    for c in s.chars().take(MAX_FOLD_CHARS) {
        let c = c.to_lowercase().next().unwrap_or(c);
        match c {
            // Combining marks fold away, so decomposed and
            // composed spellings find each other (`cafe` finds
            // `Cafe` + U+0301, as it already found `Café`).
            '\u{0300}'..='\u{036f}' | '\u{1ab0}'..='\u{1aff}' | '\u{20d0}'..='\u{20ff}' => {}
            // Greek final sigma is the same letter as sigma.
            'ς' => out.push('σ'),
            // Latin Extended table mirrors crabby-search's
            // fold, so shell and overlay search agree.
            'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' | 'ă' | 'ą' | 'ǎ' | 'ȁ' | 'ȃ' | 'ạ' | 'ả'
            | 'ấ' | 'ầ' | 'ẩ' | 'ẫ' | 'ậ' | 'ắ' | 'ằ' | 'ẳ' | 'ẵ' | 'ặ' => {
                out.push('a')
            }
            'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => out.push('c'),
            'ď' | 'đ' | 'ð' => out.push('d'),
            'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' | 'ȅ' | 'ȇ' | 'ẹ' | 'ẻ' | 'ẽ'
            | 'ế' | 'ề' | 'ể' | 'ễ' | 'ệ' => out.push('e'),
            'ĝ' | 'ğ' | 'ġ' | 'ģ' => out.push('g'),
            'ĥ' | 'ħ' => out.push('h'),
            'ì' | 'í' | 'î' | 'ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' | 'ǐ' | 'ȉ' | 'ȋ' | 'ị' | 'ỉ' => {
                out.push('i')
            }
            'ĵ' => out.push('j'),
            'ķ' => out.push('k'),
            'ĺ' | 'ļ' | 'ľ' | 'ŀ' | 'ł' => out.push('l'),
            'ñ' | 'ń' | 'ņ' | 'ň' | 'ŋ' => out.push('n'),
            'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ō' | 'ŏ' | 'ő' | 'ǒ' | 'ȍ' | 'ȏ' | 'ọ' | 'ỏ'
            | 'ố' | 'ồ' | 'ổ' | 'ỗ' | 'ộ' | 'ớ' | 'ờ' | 'ở' | 'ỡ' | 'ợ' => {
                out.push('o')
            }
            'ŕ' | 'ŗ' | 'ř' | 'ȑ' | 'ȓ' => out.push('r'),
            'ś' | 'ŝ' | 'ş' | 'š' | 'ș' => out.push('s'),
            'ţ' | 'ť' | 'ŧ' | 'ț' => out.push('t'),
            'ù' | 'ú' | 'û' | 'ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' | 'ǔ' | 'ȕ' | 'ȗ' | 'ụ'
            | 'ủ' | 'ứ' | 'ừ' | 'ử' | 'ữ' | 'ự' => out.push('u'),
            'ý' | 'ÿ' | 'ŷ' | 'ỳ' | 'ỵ' | 'ỷ' | 'ỹ' => out.push('y'),
            'ź' | 'ż' | 'ž' => out.push('z'),
            // Ligatures / sharp-s expand to their two-letter
            // spelling so "strasse" finds "Straße" and "oeuvre"
            // finds "œuvre"; a single-letter fold would lose the
            // second letter a searcher actually types.
            'ß' => out.push_str("ss"),
            'æ' => out.push_str("ae"),
            'œ' => out.push_str("oe"),
            'þ' => out.push_str("th"),
            other => out.push(other),
        }
    }
    if truncated {
        out.push_str(&format!(
            "...({} bytes, {:016x})",
            s.len(),
            redacted_overflow_hash(s, 256)
        ));
    }
    out
}

/// Picker label for one display language: languages without a
/// Settings catalogue (chrome falls back to English, row bodies
/// stay English) are labelled partial so the picker never
/// implies a full translation exists. `label` is the picker's
/// own spelling; the catalogue check keys off the language id.
pub fn language_picker_label(id: &str, label: &str) -> String {
    let label = bounded_render(label, 64);
    if Lang::has_catalogue(id) {
        label
    } else {
        format!("{label} (partial)")
    }
}

/// Same labelling keyed by picker display name, for renderers
/// whose choice options carry names rather than ids. Unknown
/// names pass through unchanged (never guessed partial).
pub fn language_picker_label_for_name(name: &str) -> String {
    // Exact catalogue spelling only: a confusable/invisible
    // respelling is an unknown name, rendered bounded, never
    // sanitized into the catalogue identity it imitates.
    if name.len() > 64 {
        return bounded_render(name, 64);
    }
    match settings::LANGUAGES.iter().find(|(_, label)| *label == name) {
        Some((id, label)) => language_picker_label(id, label),
        None => bounded_render(name, 64),
    }
}

/// Combining-mark ranges (the same table the color/fonts key
/// fold uses). Marks outside these ranges are still dropped by
/// `fold_key_char`, which maps only known letter spellings and
/// drops everything else, so the category is covered
/// generatively rather than by this list alone.
fn is_combining_mark(c: char) -> bool {
    matches!(c,
        '\u{0300}'..='\u{036f}' | '\u{0483}'..='\u{0489}'
        | '\u{0591}'..='\u{05bd}' | '\u{05bf}'
        | '\u{05c1}'..='\u{05c2}' | '\u{05c4}'..='\u{05c7}'
        | '\u{0610}'..='\u{061a}' | '\u{064b}'..='\u{065f}'
        | '\u{0670}' | '\u{06d6}'..='\u{06dc}'
        | '\u{06df}'..='\u{06e4}' | '\u{06e7}'..='\u{06e8}'
        | '\u{06ea}'..='\u{06ed}' | '\u{0711}'
        | '\u{0730}'..='\u{074a}' | '\u{07a6}'..='\u{07b0}'
        | '\u{07eb}'..='\u{07f3}' | '\u{0816}'..='\u{082d}'
        | '\u{0859}'..='\u{085b}' | '\u{08d3}'..='\u{0902}'
        | '\u{0e31}' | '\u{0e34}'..='\u{0e3a}'
        | '\u{0e47}'..='\u{0e4e}' | '\u{1ab0}'..='\u{1aff}'
        | '\u{1dc0}'..='\u{1dff}' | '\u{20d0}'..='\u{20ff}'
        | '\u{2cef}'..='\u{2cf1}' | '\u{2de0}'..='\u{2dff}'
        | '\u{302a}'..='\u{302f}' | '\u{3099}'..='\u{309a}'
        | '\u{a66f}'..='\u{a672}' | '\u{a674}'..='\u{a67d}'
        | '\u{a69e}'..='\u{a69f}' | '\u{a6f0}'..='\u{a6f1}'
        | '\u{a8e0}'..='\u{a8f1}' | '\u{a926}'..='\u{a92d}'
        | '\u{a947}'..='\u{a951}' | '\u{fb1e}'
        | '\u{fe20}'..='\u{fe2f}' | '\u{101fd}'
        | '\u{102e0}' | '\u{10376}'..='\u{1037a}'
        | '\u{10a01}'..='\u{10a0f}' | '\u{1d165}'..='\u{1d169}'
        | '\u{1d16d}'..='\u{1d172}' | '\u{1d17b}'..='\u{1d182}'
        | '\u{1d185}'..='\u{1d18b}' | '\u{1d1aa}'..='\u{1d1ad}'
        | '\u{1d242}'..='\u{1d244}' | '\u{1da00}'..='\u{1daaf}'
        | '\u{1e000}'..='\u{1e02a}' | '\u{1e130}'..='\u{1e136}'
        | '\u{e0100}'..='\u{e01ef}')
}

/// Fold one character of a config key (or a profile identity
/// being judged against a grant) to its ASCII identity letter,
/// or `None` for material that is dropped: control/invisible
/// padding, combining marks, separators, punctuation, and any
/// other unmapped character. Mapped spellings are the same
/// classes the color/fonts fold uses — case, fullwidth, circled,
/// Cyrillic/Greek confusables, accented Latin to its base —
/// extended generatively over the regular Unicode blocks
/// (parenthesized/regional/squared letters, mathematical
/// alphanumeric styles, Latin Extended) so a respelling is
/// judged as the key it imitates. Dropping unmapped material
/// means padding and marks never count toward any length bound
/// and can never shield a restrictive key. This fold judges
/// identity only; it never grants (callers require the exact
/// spelling for a grant).
fn fold_key_char(c: char) -> Option<char> {
    if c.is_control() || is_invisible_char(c) || is_combining_mark(c) {
        return None;
    }
    let n = c as u32;
    // Regular letter blocks, by formula: fullwidth, circled and
    // parenthesized letters, regional indicators, squared and
    // negative circled/squared letters.
    let block_letter = match n {
        0xff21..=0xff3a => Some(n - 0xff21),
        0xff41..=0xff5a => Some(n - 0xff41),
        0x24b6..=0x24cf => Some(n - 0x24b6),
        0x24d0..=0x24e9 => Some(n - 0x24d0),
        0x249c..=0x24b5 => Some(n - 0x249c),
        0x1f1e6..=0x1f1ff => Some(n - 0x1f1e6),
        0x1f130..=0x1f149 => Some(n - 0x1f130),
        0x1f150..=0x1f169 => Some(n - 0x1f150),
        0x1f170..=0x1f189 => Some(n - 0x1f170),
        // Mathematical alphanumeric styles: thirteen blocks of
        // capital A-Z followed by small a-z (a few holes are
        // reserved code points; folding them is restrictive
        // only, never a grant).
        0x1d400..=0x1d6a3 => {
            let offset = (n - 0x1d400) % 52;
            Some(if offset < 26 { offset } else { offset - 26 })
        }
        _ => None,
    };
    if let Some(offset) = block_letter {
        return char::from_u32(u32::from(b'a') + offset);
    }
    if c.is_ascii_alphanumeric() {
        return Some(c.to_ascii_lowercase());
    }
    // Fullwidth digits/punctuation fold like their ASCII twins;
    // punctuation then drops below.
    let c = match c {
        '\u{ff01}'..='\u{ff5e}' => char::from_u32(n - 0xfee0).unwrap_or(c),
        _ => c,
    };
    if c.is_ascii_alphanumeric() {
        return Some(c.to_ascii_lowercase());
    }
    let mapped = match c {
        // Cyrillic lookalikes of Latin letters (small + capital),
        // the color/fonts table plus its capital twins.
        '\u{0430}' | '\u{0410}' => 'a',
        '\u{0435}' | '\u{0415}' | '\u{0451}' | '\u{0401}' | '\u{044d}' | '\u{042d}'
        | '\u{0454}' | '\u{0404}' => 'e',
        '\u{043e}' | '\u{041e}' | '\u{0444}' | '\u{0424}' | '\u{044e}' | '\u{042e}' => 'o',
        '\u{0440}' | '\u{0420}' => 'p',
        '\u{0441}' | '\u{0421}' => 'c',
        '\u{0445}' | '\u{0425}' => 'x',
        '\u{0443}' | '\u{0423}' => 'y',
        '\u{0456}' | '\u{0406}' | '\u{0458}' | '\u{0408}' | '\u{0457}' | '\u{0407}' => 'i',
        '\u{0455}' | '\u{0405}' => 's',
        '\u{04bb}' | '\u{04ba}' | '\u{043d}' | '\u{041d}' => 'h',
        '\u{043a}' | '\u{041a}' => 'k',
        '\u{043c}' | '\u{041c}' => 'm',
        '\u{0442}' | '\u{0422}' => 't',
        '\u{0432}' | '\u{0412}' | '\u{044a}' | '\u{042a}' | '\u{044b}' | '\u{042b}'
        | '\u{044c}' | '\u{042c}' => 'b',
        '\u{0433}' | '\u{0413}' | '\u{044f}' | '\u{042f}' | '\u{0491}' | '\u{0490}' => 'r',
        '\u{0434}' | '\u{0414}' => 'd',
        '\u{0437}' | '\u{0417}' => '3',
        '\u{043b}' | '\u{041b}' | '\u{043f}' | '\u{041f}' => 'n',
        '\u{0446}' | '\u{0426}' => 'u',
        '\u{0447}' | '\u{0427}' => '4',
        '\u{0448}' | '\u{0428}' | '\u{0449}' | '\u{0429}' => 'w',
        '\u{0431}' | '\u{0411}' => '6',
        '\u{0436}' | '\u{0416}' => 'x',
        '\u{0438}' | '\u{0418}' | '\u{0439}' | '\u{0419}' => 'n',
        '\u{0452}' | '\u{0402}' => 'b',
        '\u{0453}' | '\u{0403}' => 'r',
        '\u{045a}' | '\u{040a}' => 'h',
        '\u{045b}' | '\u{040b}' => 'h',
        '\u{045c}' | '\u{040c}' => 'k',
        '\u{045e}' | '\u{040e}' => 'y',
        '\u{045f}' | '\u{040f}' => 'u',
        // Greek lookalikes of Latin letters (small + capital).
        '\u{03b1}' | '\u{0391}' => 'a',
        '\u{03b2}' | '\u{0392}' => 'b',
        '\u{03b3}' | '\u{0393}' => 'r',
        '\u{03b4}' | '\u{0394}' => 'd',
        '\u{03b5}' | '\u{0395}' => 'e',
        '\u{03b6}' | '\u{0396}' => 'z',
        '\u{03b7}' | '\u{0397}' => 'n',
        '\u{03b8}' | '\u{0398}' => 'o',
        '\u{03b9}' | '\u{0399}' | '\u{03ca}' | '\u{03aa}' => 'i',
        '\u{03ba}' | '\u{039a}' => 'k',
        '\u{03bb}' | '\u{039b}' => 'l',
        '\u{03bc}' | '\u{039c}' => 'm',
        '\u{03bd}' | '\u{039d}' => 'v',
        '\u{03be}' | '\u{039e}' => 'x',
        '\u{03bf}' | '\u{039f}' => 'o',
        '\u{03c0}' | '\u{03a0}' => 'n',
        '\u{03c1}' | '\u{03a1}' => 'p',
        '\u{03c2}' | '\u{03c3}' | '\u{03a3}' | '\u{03f2}' | '\u{03f9}' => 'c',
        '\u{03c4}' | '\u{03a4}' => 't',
        '\u{03c5}' | '\u{03a5}' | '\u{03cb}' | '\u{03ab}' => 'u',
        '\u{03c6}' | '\u{03a6}' => 'o',
        '\u{03c7}' | '\u{03a7}' => 'x',
        '\u{03c8}' | '\u{03a8}' => 'y',
        '\u{03c9}' | '\u{03a9}' => 'w',
        // Accented Latin folds to its base letter: Latin-1,
        // Latin Extended-A/B letter groups, and the Latin
        // Extended Additional base-letter ranges.
        '\u{00e0}'..='\u{00e6}'
        | '\u{00c0}'..='\u{00c6}'
        | '\u{0100}'..='\u{0105}'
        | '\u{01ce}'
        | '\u{01cd}'
        | '\u{01df}'
        | '\u{01de}'
        | '\u{01e1}'
        | '\u{01e0}'
        | '\u{01fb}'
        | '\u{01fa}'
        | '\u{0201}'
        | '\u{0200}'
        | '\u{0203}'
        | '\u{0202}'
        | '\u{0227}'
        | '\u{0226}'
        | '\u{1e00}'..='\u{1e01}'
        | '\u{1ea0}'..='\u{1eb7}' => 'a',
        '\u{1e02}'..='\u{1e07}' => 'b',
        '\u{00e7}' | '\u{00c7}' | '\u{0106}'..='\u{010d}' | '\u{1e08}'..='\u{1e09}' => 'c',
        '\u{00f0}' | '\u{00d0}' | '\u{010e}'..='\u{0111}' | '\u{1e0a}'..='\u{1e13}' => 'd',
        '\u{00e8}'..='\u{00eb}'
        | '\u{00c8}'..='\u{00cb}'
        | '\u{0112}'..='\u{011b}'
        | '\u{0205}'
        | '\u{0204}'
        | '\u{0207}'
        | '\u{0206}'
        | '\u{0229}'
        | '\u{0228}'
        | '\u{1e14}'..='\u{1e1d}'
        | '\u{1eb8}'..='\u{1ec7}' => 'e',
        '\u{1e1e}'..='\u{1e1f}' => 'f',
        '\u{011c}'..='\u{0123}'
        | '\u{01e7}'
        | '\u{01e6}'
        | '\u{01f5}'
        | '\u{01f4}'
        | '\u{1e20}'..='\u{1e21}' => 'g',
        '\u{0124}'..='\u{0127}'
        | '\u{021f}'
        | '\u{021e}'
        | '\u{1e22}'..='\u{1e2b}'
        | '\u{1e96}' => 'h',
        '\u{00ec}'..='\u{00ef}'
        | '\u{00cc}'..='\u{00cf}'
        | '\u{0128}'..='\u{0131}'
        | '\u{01d0}'
        | '\u{01cf}'
        | '\u{0209}'
        | '\u{0208}'
        | '\u{020b}'
        | '\u{020a}'
        | '\u{1e2c}'..='\u{1e2f}'
        | '\u{1ec8}'..='\u{1ecb}' => 'i',
        '\u{0134}'..='\u{0135}' | '\u{01f0}' => 'j',
        '\u{0136}'..='\u{0138}' | '\u{01e9}' | '\u{01e8}' | '\u{1e30}'..='\u{1e35}' => 'k',
        '\u{0139}'..='\u{0142}' | '\u{1e36}'..='\u{1e3b}' => 'l',
        '\u{1e3c}'..='\u{1e43}' => 'm',
        '\u{00f1}'
        | '\u{00d1}'
        | '\u{0143}'..='\u{014b}'
        | '\u{01f9}'
        | '\u{01f8}'
        | '\u{0215}'
        | '\u{0214}'
        | '\u{1e44}'..='\u{1e4b}' => 'n',
        '\u{00f2}'..='\u{00f6}'
        | '\u{00d2}'..='\u{00d6}'
        | '\u{00f8}'
        | '\u{00d8}'
        | '\u{014c}'..='\u{0153}'
        | '\u{01d2}'
        | '\u{01d1}'
        | '\u{01eb}'
        | '\u{01ea}'
        | '\u{01ed}'
        | '\u{01ec}'
        | '\u{01ff}'
        | '\u{01fe}'
        | '\u{020d}'
        | '\u{020c}'
        | '\u{020f}'
        | '\u{020e}'
        | '\u{022b}'
        | '\u{022a}'
        | '\u{022d}'
        | '\u{022c}'
        | '\u{022f}'
        | '\u{022e}'
        | '\u{0231}'
        | '\u{0230}'
        | '\u{1e4c}'..='\u{1e53}'
        | '\u{1ecc}'..='\u{1ee3}' => 'o',
        '\u{1e54}'..='\u{1e57}' => 'p',
        '\u{0154}'..='\u{0159}'
        | '\u{0211}'
        | '\u{0210}'
        | '\u{0213}'
        | '\u{0212}'
        | '\u{1e58}'..='\u{1e5f}' => 'r',
        '\u{00df}'
        | '\u{015a}'..='\u{0161}'
        | '\u{0219}'
        | '\u{0218}'
        | '\u{1e60}'..='\u{1e69}'
        | '\u{1e9b}' => 's',
        '\u{00fe}'
        | '\u{00de}'
        | '\u{0162}'..='\u{0167}'
        | '\u{021b}'
        | '\u{021a}'
        | '\u{1e6a}'..='\u{1e71}'
        | '\u{1e97}' => 't',
        '\u{00f9}'..='\u{00fc}'
        | '\u{00d9}'..='\u{00dc}'
        | '\u{0168}'..='\u{0173}'
        | '\u{01d4}'
        | '\u{01d3}'
        | '\u{01d6}'
        | '\u{01d5}'
        | '\u{01d8}'
        | '\u{01d7}'
        | '\u{01da}'
        | '\u{01d9}'
        | '\u{01dc}'
        | '\u{01db}'
        | '\u{0217}'
        | '\u{0216}'
        | '\u{1e72}'..='\u{1e7b}'
        | '\u{1ee4}'..='\u{1ef1}' => 'u',
        '\u{1e7c}'..='\u{1e7f}' => 'v',
        '\u{0174}'..='\u{0175}' | '\u{1e80}'..='\u{1e89}' | '\u{1e98}' => 'w',
        '\u{1e8a}'..='\u{1e8d}' => 'x',
        '\u{00fd}'
        | '\u{00ff}'
        | '\u{00dd}'
        | '\u{0176}'..='\u{0178}'
        | '\u{0233}'
        | '\u{0232}'
        | '\u{1e8e}'..='\u{1e8f}'
        | '\u{1e99}'
        | '\u{1ef2}'..='\u{1ef9}' => 'y',
        '\u{0179}'..='\u{017e}' | '\u{1e90}'..='\u{1e95}' => 'z',
        '\u{017f}' => 's',
        // Latin Extended-B and IPA letter spellings of the
        // same base letters (horn/stroke/hook forms included).
        '\u{0250}'..='\u{0252}' | '\u{023a}' | '\u{028c}' => 'a',
        '\u{0180}'..='\u{0185}' | '\u{0253}' => 'b',
        '\u{0187}'..='\u{0188}' | '\u{0255}' | '\u{023b}'..='\u{023c}' => 'c',
        '\u{0189}'..='\u{018c}' | '\u{0256}'..='\u{0257}' => 'd',
        '\u{018e}'..='\u{0190}'
        | '\u{0258}'..='\u{025e}'
        | '\u{0246}'..='\u{0247}'
        | '\u{029a}' => 'e',
        '\u{0191}'..='\u{0192}' => 'f',
        '\u{0193}' | '\u{0260}'..='\u{0261}' | '\u{029b}' => 'g',
        '\u{0265}'..='\u{0267}' => 'h',
        '\u{0196}'..='\u{0197}' | '\u{0268}'..='\u{0269}' => 'i',
        '\u{025f}' | '\u{0248}'..='\u{0249}' => 'j',
        '\u{0198}'..='\u{0199}' => 'k',
        '\u{019a}' | '\u{026b}'..='\u{026e}' | '\u{023d}' => 'l',
        '\u{019c}' | '\u{026f}'..='\u{0271}' => 'm',
        '\u{019d}'..='\u{019e}' | '\u{0272}'..='\u{0273}' => 'n',
        '\u{019f}'..='\u{01a1}' | '\u{0275}'..='\u{0278}' | '\u{0254}' => 'o',
        '\u{01a4}'..='\u{01a5}' => 'p',
        '\u{024a}'..='\u{024b}' | '\u{02a0}' => 'q',
        '\u{01a6}' | '\u{0279}'..='\u{027d}' | '\u{0281}' | '\u{024c}'..='\u{024d}' => 'r',
        '\u{01a9}'..='\u{01aa}' | '\u{0282}'..='\u{0283}' | '\u{0286}' | '\u{023f}' => 's',
        '\u{01ab}'..='\u{01ae}' | '\u{0287}'..='\u{0288}' | '\u{023e}' => 't',
        '\u{01af}'..='\u{01b1}' | '\u{0289}'..='\u{028a}' => 'u',
        '\u{01b2}' | '\u{028b}' => 'v',
        '\u{01b3}'..='\u{01b4}' | '\u{028e}' | '\u{024e}'..='\u{024f}' => 'y',
        '\u{01b5}'..='\u{01b7}' | '\u{0290}'..='\u{0293}' | '\u{0240}' => 'z',
        // Small-capital and modifier spellings of Latin letters.
        '\u{1d00}' => 'a',
        '\u{0299}' => 'b',
        '\u{1d04}' => 'c',
        '\u{1d05}' => 'd',
        '\u{1d07}' => 'e',
        '\u{a730}' => 'f',
        '\u{0262}' => 'g',
        '\u{029c}' => 'h',
        '\u{026a}' => 'i',
        '\u{1d0a}' => 'j',
        '\u{1d0b}' => 'k',
        '\u{029f}' => 'l',
        '\u{1d0d}' => 'm',
        '\u{0274}' => 'n',
        '\u{1d0f}' => 'o',
        '\u{1d18}' => 'p',
        '\u{0280}' => 'r',
        '\u{a731}' => 's',
        '\u{1d1b}' => 't',
        '\u{1d1c}' => 'u',
        '\u{1d20}' => 'v',
        '\u{1d21}' => 'w',
        '\u{028f}' => 'y',
        '\u{1d22}' => 'z',
        _ => return None,
    };
    Some(mapped)
}

/// Folded identity of a whole key for duplicate/collision
/// judgement: segments (below) joined, so case, separator,
/// fullwidth, circled, combining, invisible, confusable and
/// accented respellings of one key collide, while the exact
/// spelling remains the only grant. `None` over budget.
fn folded_key_identity(key: &str) -> Option<String> {
    if key.len() > MAX_IDENTITY_BYTES {
        return None;
    }
    let segments = key_segments(key);
    let joined: String = segments.concat();
    if joined.len() > MAX_KEY_BYTES {
        None
    } else {
        Some(joined)
    }
}

// ------------------------------------------------------- sensitive keys

/// Credential-name judgement is one category class, shared by
/// config keys, audit/history ids and detail, export, and
/// executor pre-judgement. A name is judged on its folded
/// segments: case, separators, camel humps, fullwidth/circled/
/// mathematical spellings, combining marks, invisible padding,
/// Cyrillic/Greek confusables, accented Latin, percent/entity/
/// backslash-encoded spellings, plurals, digit suffixes and
/// leet spellings all judge like the plain name they imitate,
/// and padding never shields a restrictive segment. Short
/// stems (pin/pass/pwd/auth/session/cookie/key/basic) are weak:
/// they judge as the last segment or before a material segment
/// (`session.id`, `cookie.value`), so benign twins stay exact
/// (`session.timeout`, `cookie.banner`, `keyboard`, `author`,
/// `tokenizer`, `secretary`, `passage`, `sticky_keys`,
/// `require-password`). Strong stems judge in any position
/// unless a topic segment follows (`password.policy` prose)
/// or a require- prefix makes it a policy flag. Glued
/// compounds judge by ending/prefix category
/// (`userpassword`, `secretkey`, `sessionid`, `masterkey`),
/// with ordinary bearers standing (`monkey`, `barcode`,
/// `catchphrase`, `compass`, `pinpoint`).
const CREDENTIAL_NEEDLES: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "passcode",
    "passkey",
    "pincode",
    "otpcode",
    "authcode",
    "recoverycode",
    "secretkey",
    "accesskey",
    "privatekey",
    "apikey",
    "authkey",
    "credential",
    "authorization",
    "bearer",
    "token",
    "secret",
    "mnemonic",
    "cookie",
    "session",
    "pass",
    "pin",
    "pwd",
    "auth",
    "otp",
    "mfa",
    "2fa",
    "basic",
    "key",
];
const WEAK_STEMS: &[&str] = &[
    "pass", "pin", "pwd", "auth", "otp", "mfa", "2fa", "basic", "cookie", "session", "key",
];
const TOPIC_SEGMENTS: &[&str] = &[
    "policy",
    "policies",
    "rules",
    "count",
    "menu",
    "status",
    "settings",
    "recipe",
    "recipes",
    "guide",
    "help",
    "info",
    "page",
    "expiry",
    "timeout",
    "limit",
    "banner",
    "through",
    "drop",
    "feature",
    "layout",
    "enabled",
    "disabled",
    "required",
    "requirement",
    "length",
    "complexity",
    "method",
    "methods",
    "type",
    "kind",
    "mode",
    "mins",
    "minutes",
    "secs",
    "seconds",
    "hours",
    "days",
    "on",
    "wake",
];
const MATERIAL_SEGMENTS: &[&str] = &[
    "hash", "value", "key", "code", "token", "secret", "id", "data", "field", "header", "digest",
    "salt", "cookie", "session", "entry", "material", "store", "pair", "ring", "file", "text",
    "string",
];
/// Modifiers that make a following key/keys segment an input
/// feature, not credential material (`sticky_keys`,
/// `filter_keys`, `mouse_keys`).
const BENIGN_KEY_MODIFIERS: &[&str] = &[
    "sticky", "filter", "mouse", "slow", "bounce", "hot", "shortcut", "media", "function", "arrow",
    "dead", "compose", "toggle",
];

/// Decode percent/entity/backslash joiners and fullwidth
/// separators before judgement, bounded: at most three passes
/// over an already-bounded input, each no longer than its
/// input, so double-encoded shapes judge like their literal
/// twins and floods stay linear. With `drop_malformed`, a
/// malformed escape is dropped as a joiner (key judgement:
/// `pass%zzword` is the password key it imitates); without
/// it, malformed escapes stay for the caller's own
/// credential-position handling (detail judgement).
fn decode_encoded_joiners(text: &str, drop_malformed: bool) -> String {
    fn printable(code: u32) -> Option<char> {
        char::from_u32(code)
            .map(|c| {
                if is_joiner_char(c) {
                    JOINER_SENTINEL
                } else {
                    c
                }
            })
            .filter(|c| matches!(*c, ' '..='~' | JOINER_SENTINEL))
    }
    fn hex_val(bytes: &[u8]) -> Option<u32> {
        let mut value: u32 = 0;
        for b in bytes {
            value = value * 16 + char::from(*b).to_digit(16)?;
        }
        Some(value)
    }
    fn named_entity(name: &str) -> Option<char> {
        match name.to_ascii_lowercase().as_str() {
            "equals" => Some('='),
            "colon" => Some(':'),
            "tab" | "nbsp" | "newline" => Some(JOINER_SENTINEL),
            "sol" => Some('/'),
            "commat" => Some('@'),
            "semi" => Some(';'),
            "comma" => Some(','),
            "hyphen" | "dash" => Some('-'),
            "lowbar" => Some('_'),
            "period" => Some('.'),
            "plus" => Some('+'),
            "percnt" => Some('%'),
            "amp" => Some('&'),
            "num" => Some('#'),
            "bsol" => Some('\\'),
            "vert" | "verbar" => Some('|'),
            "dollar" => Some('$'),
            "excl" => Some('!'),
            "ast" => Some('*'),
            "quest" => Some('?'),
            "hat" => Some('^'),
            "grave" => Some('`'),
            "tilde" => Some('~'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "lpar" => Some('('),
            "rpar" => Some(')'),
            "lsqb" => Some('['),
            "rsqb" => Some(']'),
            "lcub" => Some('{'),
            "rcub" => Some('}'),
            _ => None,
        }
    }
    // An encoded separator in credential position fails
    // closed whatever character it decodes to: decoding a
    // named/numeric entity (or percent/backslash/fullwidth
    // spelling) to a punctuation mark outside the glued
    // set (`password&ast;hunter`, `password&sol;hunter`)
    // must not launder it into a shield, so it judges as
    // a glued separator between the key/marker and its
    // value. Topic/flag twins (`password&ast;policy`,
    // `require-password&ast;true`) keep their prose
    // judgement, and benign bearers stay exact.
    fn credential_position(out: &str) -> bool {
        // Folded key/marker immediately before the encoded
        // separator, however spelled: joiner/Unicode-space
        // split (`pass<ZWSP>word`, `bea<NBSP>rer`), leet
        // (`pa$$word`, `p@ssword`), accented, or already
        // followed by a separator run from a chained encoded
        // separator (`password&ast;&ast;`, `password&lpar;&rpar;`)
        // all judge as the key/marker they spell, so a
        // chained encoding cannot launder the value.
        let tail: Vec<char> = out.chars().rev().take(192).collect();
        let mut start = 0;
        while start < tail.len()
            && (tail[start] == JOINER_SENTINEL
                || is_joiner_char(tail[start])
                || matches!(
                    tail[start],
                    '~' | '*'
                        | '('
                        | ')'
                        | '['
                        | ']'
                        | '{'
                        | '}'
                        | ','
                        | ';'
                        | ':'
                        | '='
                        | '+'
                        | '#'
                        | '|'
                        | '\\'
                        | '&'
                        | '%'
                        | '\''
                        | '"'
                        | '<'
                        | '>'
                        | '?'
                        | '/'
                        | '^'
                        | '`'
                ))
        {
            start += 1;
        }
        let mut token: Vec<char> = Vec::new();
        for c in &tail[start..] {
            if c.is_alphanumeric()
                || matches!(c, '-' | '_' | '.' | '@' | '$' | '!')
                || *c == JOINER_SENTINEL
                || is_joiner_char(*c)
            {
                token.push(*c);
            } else {
                break;
            }
        }
        token.reverse();
        let before: String = token
            .into_iter()
            .filter(|c| *c != JOINER_SENTINEL && !is_joiner_char(*c))
            .collect();
        !before.is_empty()
            && (credential_name(&before)
                || matches!(key_segments(&before).concat().as_str(), "bearer" | "basic"))
    }
    fn judged_char(out: &str, c: char) -> char {
        if c.is_alphanumeric()
            || c == JOINER_SENTINEL
            || matches!(
                c,
                ' ' | '=' | ':' | '+' | '@' | '#' | '|' | '~' | '\\' | '$' | '!' | '&' | '%'
            )
            || !credential_position(out)
        {
            c
        } else {
            '~'
        }
    }
    fn pass(text: &str, drop_malformed: bool) -> (String, bool) {
        let bytes = text.as_bytes();
        let mut out = String::with_capacity(text.len());
        let mut changed = false;
        let mut i = 0;
        while i < bytes.len() {
            let rest = &text[i..];
            let first = rest.chars().next().unwrap_or('\0');
            // Fullwidth compatibility characters fold to
            // their ASCII twins (letters included, so a
            // fullwidth key judges like its ASCII twin).
            if ('\u{ff01}'..='\u{ff5e}').contains(&first) || first == '\u{3000}' {
                let folded = if first == '\u{3000}' {
                    JOINER_SENTINEL
                } else {
                    char::from_u32(first as u32 - 0xfee0).unwrap_or(first)
                };
                out.push(judged_char(&out, folded));
                i += first.len_utf8();
                changed = true;
                continue;
            }
            if rest.starts_with('%') {
                if i + 3 <= bytes.len() {
                    if let Some(c) = hex_val(&bytes[i + 1..i + 3]).and_then(printable) {
                        out.push(judged_char(&out, c));
                        i += 3;
                        changed = true;
                        continue;
                    }
                }
                if !drop_malformed && credential_position(&out) {
                    // Malformed escape in credential position
                    // fails closed as a glued separator.
                    let body = rest[1..]
                        .chars()
                        .take(2)
                        .take_while(|c| c.is_ascii_alphanumeric())
                        .map(char::len_utf8)
                        .sum::<usize>();
                    out.push('~');
                    i += 1 + body;
                    changed = true;
                    continue;
                }
                if drop_malformed {
                    // Drop the marker and its malformed body:
                    // the escape is a joiner, not a shield.
                    let body = rest[1..]
                        .chars()
                        .take(2)
                        .take_while(|c| c.is_ascii_alphanumeric())
                        .map(char::len_utf8)
                        .sum::<usize>();
                    i += 1 + body;
                    changed = true;
                    continue;
                }
                out.push('%');
                i += 1;
                continue;
            }
            if rest.starts_with("&#") {
                let body = &rest[2..];
                let (digits, radix) = if let Some(hex) = body.strip_prefix(['x', 'X']) {
                    (
                        hex.chars()
                            .take(7)
                            .take_while(|c| c.is_ascii_hexdigit())
                            .collect::<String>(),
                        16,
                    )
                } else {
                    (
                        body.chars()
                            .take(7)
                            .take_while(|c| c.is_ascii_digit())
                            .collect::<String>(),
                        10,
                    )
                };
                if !digits.is_empty() && digits.len() <= 6 {
                    if let Some(c) = u32::from_str_radix(&digits, radix).ok().and_then(printable) {
                        let mut consumed = 2 + digits.len() + usize::from(radix == 16);
                        if rest[consumed..].starts_with(';') {
                            consumed += 1;
                        }
                        out.push(judged_char(&out, c));
                        i += consumed;
                        changed = true;
                        continue;
                    }
                }
                if !drop_malformed && credential_position(&out) {
                    let body_len = rest[2..]
                        .chars()
                        .take(16)
                        .take_while(|c| c.is_ascii_alphanumeric())
                        .map(char::len_utf8)
                        .sum::<usize>();
                    let mut skip = 2 + body_len;
                    if rest[skip..].starts_with(';') {
                        skip += 1;
                    }
                    out.push('~');
                    i += skip;
                    changed = true;
                    continue;
                }
                if drop_malformed {
                    let body_len = rest[2..]
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric())
                        .map(char::len_utf8)
                        .sum::<usize>();
                    let mut skip = 2 + body_len;
                    if rest[skip..].starts_with(';') {
                        skip += 1;
                    }
                    i += skip;
                    changed = true;
                    continue;
                }
                out.push('&');
                i += 1;
                continue;
            }
            if rest.starts_with('&') {
                let name: String = rest[1..]
                    .chars()
                    .take(17)
                    .take_while(|c| c.is_ascii_alphanumeric())
                    .collect();
                if !name.is_empty() && rest[1 + name.len()..].starts_with(';') {
                    if let Some(c) = named_entity(&name) {
                        out.push(judged_char(&out, c));
                        i += 1 + name.len() + 1;
                        changed = true;
                        continue;
                    }
                    if !drop_malformed && credential_position(&out) {
                        // Unknown entity in credential position
                        // fails closed as a glued separator.
                        out.push('~');
                        i += 1 + name.len() + 1;
                        changed = true;
                        continue;
                    }
                    if drop_malformed {
                        i += 1 + name.len() + 1;
                        changed = true;
                        continue;
                    }
                }
                out.push('&');
                i += 1;
                continue;
            }
            if rest.starts_with("\\u") || rest.starts_with("\\x") {
                let width = if rest.starts_with("\\u") { 4 } else { 2 };
                if i + 2 + width <= bytes.len() {
                    if let Some(c) = hex_val(&bytes[i + 2..i + 2 + width]).and_then(printable) {
                        out.push(judged_char(&out, c));
                        i += 2 + width;
                        changed = true;
                        continue;
                    }
                }
                if !drop_malformed && credential_position(&out) {
                    let body = rest[2..]
                        .chars()
                        .take(width)
                        .take_while(|c| c.is_ascii_alphanumeric())
                        .map(char::len_utf8)
                        .sum::<usize>();
                    out.push('~');
                    i += 2 + body;
                    changed = true;
                    continue;
                }
                if drop_malformed {
                    let body = rest[2..]
                        .chars()
                        .take(width)
                        .take_while(|c| c.is_ascii_alphanumeric())
                        .map(char::len_utf8)
                        .sum::<usize>();
                    i += 2 + body;
                    changed = true;
                    continue;
                }
                out.push('\\');
                i += 1;
                continue;
            }
            if drop_malformed && rest.starts_with('\\') && rest.len() > 1 {
                // A stray backslash joiner (`pass\word`)
                // does not shield the key it splits.
                i += 1;
                changed = true;
                continue;
            }
            out.push(first);
            i += first.len_utf8();
        }
        (out, changed)
    }
    let mut current = text.to_string();
    // Chained encodings decode level by level; bounded
    // passes over bounded input stay linear.
    for _ in 0..16 {
        let (next, changed) = pass(&current, drop_malformed);
        current = next;
        if !changed {
            break;
        }
    }
    current
}

/// Folded segments of a key/name: decoded, invisible and
/// combining material dropped as joiners, mapped spellings
/// folded to ASCII identity letters, camel humps and every
/// other separator splitting segments. Leet symbols inside a
/// segment (`p@ssword`, `pa$$word`) fold to their letters.
/// Caller bounds the input length first.
fn key_segments(key: &str) -> Vec<String> {
    let decoded = decode_encoded_joiners(key, true);
    let chars: Vec<char> = decoded.chars().collect();
    let mut segments: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut prev_lower_or_digit = false;
    let mut prev_upper = false;
    for (idx, c) in chars.iter().enumerate() {
        let c = *c;
        if c.is_control() || is_invisible_char(c) || is_combining_mark(c) {
            continue;
        }
        let mapped = match c {
            '@' => Some('a'),
            '$' => Some('s'),
            '!' => Some('i'),
            _ => fold_key_char(c),
        };
        match mapped {
            Some(m) => {
                let next_lower = chars.get(idx + 1).is_some_and(|n| n.is_lowercase());
                if !cur.is_empty()
                    && c.is_uppercase()
                    && (prev_lower_or_digit || (prev_upper && next_lower))
                {
                    segments.push(std::mem::take(&mut cur));
                }
                prev_lower_or_digit = c.is_lowercase() || c.is_ascii_digit();
                prev_upper = c.is_uppercase();
                cur.push(m);
            }
            None => {
                if !cur.is_empty() {
                    segments.push(std::mem::take(&mut cur));
                }
                prev_lower_or_digit = false;
                prev_upper = false;
            }
        }
    }
    if !cur.is_empty() {
        segments.push(cur);
    }
    segments
}

/// Longest folded segment that can equal a needle, material
/// or topic form. Longer segments judge generatively (glued
/// endings, reduced short bases) and never materialize a
/// form per reduction step: a plural flood (`es` repeated)
/// is one linear chain, not a quadratic pile of owned bases.
const MAX_SEGMENT_FORM_BYTES: usize = 64;

/// Visit every digit-suffix/plural base of `start` in one
/// iterative chain over a single owned buffer, truncating in
/// place. The reduction is a chain, never a tree: a digit
/// suffix and a plural suffix cannot both apply to one form.
fn bases_chain(start: &str, visit: &mut impl FnMut(&str)) {
    let mut cur = start.to_string();
    loop {
        visit(&cur);
        let no_digits = cur.trim_end_matches(|c: char| c.is_ascii_digit()).len();
        if no_digits < cur.len() {
            if no_digits == 0 {
                break;
            }
            cur.truncate(no_digits);
            continue;
        }
        if cur.ends_with("ies") {
            if cur.len() - 3 < 2 {
                break;
            }
            cur.truncate(cur.len() - 3);
            cur.push('y');
        } else if cur.ends_with("es") {
            if cur.len() - 2 < 2 {
                break;
            }
            cur.truncate(cur.len() - 2);
        } else if cur.ends_with('s') && !cur.ends_with("ss") && cur.len() > 2 {
            cur.truncate(cur.len() - 1);
        } else {
            break;
        }
    }
}

fn leet_reading(s: &str, one: char) -> String {
    s.chars()
        .map(|c| match c {
            '0' => 'o',
            '1' => one,
            '3' => 'e',
            '4' => 'a',
            '5' => 's',
            '6' => 'g',
            '7' => 't',
            '8' => 'b',
            other => other,
        })
        .collect()
}

/// Judgement forms of one folded segment: itself, digit-
/// suffix and plural bases (`passwords`, `pwd2`, `cookies`),
/// and leet readings (`p4ssw0rd`, `t0ken`, `p1n`). Forms are
/// judgement only, never an output rewrite. Only bounded
/// forms are returned: callers compare against short needle/
/// material/topic lists, and a long segment's short reduced
/// base (`key` under a plural flood) still surfaces, while
/// its long glued endings judge in `credential_segment_core`
/// without materializing forms.
fn segment_forms(seg: &str) -> Vec<String> {
    let mut forms: Vec<String> = Vec::new();
    let mut collect = |form: &str| {
        if form.len() <= MAX_SEGMENT_FORM_BYTES && !forms.iter().any(|f| f == form) {
            forms.push(form.to_string());
        }
    };
    bases_chain(seg, &mut collect);
    for one in ['i', 'l'] {
        let mapped = leet_reading(seg, one);
        if mapped != seg {
            bases_chain(&mapped, &mut collect);
        }
    }
    forms
}

fn form_in(forms: &[String], list: &[&str]) -> bool {
    forms.iter().any(|f| list.contains(&f.as_str()))
}

/// One folded segment as credential material, by category:
/// exact needle, glued compound ending in a long needle or a
/// short stem with no benign bearer, needle plus material
/// suffix, or a key/code/phrase ending over a credential
/// stem. Ordinary bearers and topic suffixes stand.
fn credential_segment_core(seg: &str) -> bool {
    fn core(k: &str) -> bool {
        // Require-prefixed policy flags and topic-suffixed
        // glued forms are benign audit material
        // (`requirepassword`, `sessiontimeout`,
        // `cookiebanner`, `passwordpolicy`).
        for prefix in ["require", "requires", "required"] {
            if let Some(rest) = k.strip_prefix(prefix) {
                if CREDENTIAL_NEEDLES.contains(&rest)
                    || CREDENTIAL_NEEDLES.iter().any(|needle| {
                        rest.strip_prefix(needle)
                            .is_some_and(|tail| TOPIC_SEGMENTS.contains(&tail))
                    })
                {
                    return false;
                }
            }
        }
        if CREDENTIAL_NEEDLES.iter().any(|needle| {
            k.strip_prefix(needle)
                .is_some_and(|tail| TOPIC_SEGMENTS.contains(&tail))
        }) {
            return false;
        }
        CREDENTIAL_NEEDLES.iter().any(|needle| {
            k == *needle || (needle.len() >= 5 && k.len() > needle.len() && k.ends_with(needle))
        }) || ["pwd", "otp", "auth", "mfa", "2fa"]
            .iter()
            .any(|ending| k.len() > ending.len() && k.ends_with(ending))
            || CREDENTIAL_NEEDLES.iter().any(|needle| {
                k.strip_prefix(needle).is_some_and(|rest| {
                    MATERIAL_SEGMENTS.contains(&rest) || CREDENTIAL_NEEDLES.contains(&rest)
                })
            })
            || k.strip_suffix("key").is_some_and(|stem| {
                stem.len() >= 2
                    && !matches!(
                        stem,
                        "mon"
                            | "hoc"
                            | "don"
                            | "tur"
                            | "whis"
                            | "turn"
                            | "low"
                            | "sticky"
                            | "filter"
                            | "mouse"
                            | "hot"
                    )
            })
            || k.strip_suffix("code").is_some_and(|stem| {
                stem.len() >= 3
                    && !matches!(
                        stem,
                        "bar"
                            | "zip"
                            | "post"
                            | "area"
                            | "country"
                            | "source"
                            | "dress"
                            | "html"
                            | "uni"
                            | "morse"
                    )
            })
            || k.strip_suffix("phrase")
                .is_some_and(|stem| stem.len() >= 3 && !matches!(stem, "catch" | "para"))
    }
    if segment_forms(seg).iter().any(|form| core(form)) {
        return true;
    }
    if seg.len() <= MAX_SEGMENT_FORM_BYTES {
        return false;
    }
    // Long segment: only glued endings can judge (every
    // prefix-anchored form is short and covered above), so
    // judge the reduced suffix window generatively, plain
    // and leet readings alike, without materializing forms.
    // A stem seen through a truncated window is never the
    // short benign bearer it resembles (`<long>monkey`).
    fn ending_core(k: &str, truncated: bool) -> bool {
        CREDENTIAL_NEEDLES
            .iter()
            .any(|needle| needle.len() >= 5 && k.len() > needle.len() && k.ends_with(needle))
            || ["pwd", "otp", "auth", "mfa", "2fa"]
                .iter()
                .any(|ending| k.len() > ending.len() && k.ends_with(ending))
            || k.strip_suffix("key").is_some_and(|stem| {
                stem.len() >= 2
                    && (truncated
                        || !matches!(
                            stem,
                            "mon"
                                | "hoc"
                                | "don"
                                | "tur"
                                | "whis"
                                | "turn"
                                | "low"
                                | "sticky"
                                | "filter"
                                | "mouse"
                                | "hot"
                        ))
            })
            || k.strip_suffix("code").is_some_and(|stem| {
                stem.len() >= 3
                    && (truncated
                        || !matches!(
                            stem,
                            "bar"
                                | "zip"
                                | "post"
                                | "area"
                                | "country"
                                | "source"
                                | "dress"
                                | "html"
                                | "uni"
                                | "morse"
                        ))
            })
            || k.strip_suffix("phrase").is_some_and(|stem| {
                stem.len() >= 3 && (truncated || !matches!(stem, "catch" | "para"))
            })
    }
    let window_start = seg
        .char_indices()
        .rev()
        .nth(127)
        .map(|(i, _)| i)
        .unwrap_or(0);
    let window = &seg[window_start..];
    let truncated = window_start > 0;
    let mut found = false;
    let mut check = |form: &str| {
        if !found && ending_core(form, truncated) {
            found = true;
        }
    };
    bases_chain(window, &mut check);
    for one in ['i', 'l'] {
        let mapped = leet_reading(window, one);
        if mapped != window {
            bases_chain(&mapped, &mut check);
        }
    }
    found
}

fn weak_segment(seg: &str) -> bool {
    form_in(&segment_forms(seg), WEAK_STEMS)
}

/// Credential-name judgement over folded segments (audit /
/// history / detail identity). See the category note above.
fn credential_name_segments(segments: &[String]) -> bool {
    if segments.is_empty() {
        return false;
    }
    // Benign key/keys after an input-feature modifier, and
    // require-prefixed policy flags, never judge; the rest of
    // the name still can (`sticky_keys.password`).
    let benign_at = |i: usize| -> bool {
        let seg = &segments[i];
        let prev = i.checked_sub(1).map(|p| segments[p].as_str());
        (form_in(&segment_forms(seg), &["key"])
            && prev.is_some_and(|p| BENIGN_KEY_MODIFIERS.contains(&p)))
            || (credential_segment_core(seg)
                && prev.is_some_and(|p| {
                    matches!(p, "require" | "requires" | "required" | "requirement")
                })
                && segments
                    .get(i + 1)
                    .is_none_or(|next| TOPIC_SEGMENTS.contains(&next.as_str())))
    };
    // Joined spelling (`pass.word`, `api.key`, `user.password`)
    // judges as one segment, unless every credential part of
    // it is a benign-at position above.
    let joined: String = segments.concat();
    if credential_segment_core(&joined) && !benign_at(segments.len() - 1) {
        return true;
    }
    segments.iter().enumerate().any(|(i, seg)| {
        if benign_at(i) || !credential_segment_core(seg) {
            return false;
        }
        match segments.get(i + 1) {
            None => true,
            Some(next) if TOPIC_SEGMENTS.contains(&next.as_str()) => false,
            Some(next) if weak_segment(seg) => {
                MATERIAL_SEGMENTS.contains(&next.as_str()) || credential_segment_core(next)
            }
            Some(_) => true,
        }
    })
}

/// True when a name (config key, history id, detail token) is
/// credential material by the shared category judgement.
/// Over-budget names fail closed.
fn credential_name(name: &str) -> bool {
    if name.len() > MAX_IDENTITY_BYTES {
        return true;
    }
    credential_name_segments(&key_segments(name))
}

/// Security-posture segments: an import must not flip
/// auto-login, agent permissions, sign-in options, lock
/// policy or the privacy sensors, wherever spelled. Config
/// judgement only; audit detail about them stays exact.
fn posture_segments(segments: &[String]) -> bool {
    let has = |word: &str| {
        segments
            .iter()
            .any(|seg| form_in(&segment_forms(seg), &[word]))
    };
    if [
        "agent",
        "signin",
        "location",
        "microphone",
        "camera",
        "hotspot",
    ]
    .iter()
    .any(|word| has(word))
    {
        return true;
    }
    let joined: String = segments.concat();
    if [
        "autologin",
        "remotedesktop",
        "nearbydiscoverable",
        "activityhistory",
        "agentaccess",
        "signin",
    ]
    .iter()
    .any(|phrase| joined.contains(phrase))
    {
        return true;
    }
    // Require-password style lock policy restricts in config
    // even though its audit echo is benign.
    if segments.windows(2).any(|w| {
        matches!(w[0].as_str(), "require" | "requires" | "required")
            && credential_segment_core(&w[1])
    }) {
        return true;
    }
    // Family child data: names, limits, bedtimes and app lists
    // under a family segment that names a child (or the ext
    // family module at all) never export or import.
    if has("family")
        && ["child", "children", "kid", "kids"]
            .iter()
            .any(|word| has(word))
    {
        return true;
    }
    if segments.windows(2).any(|w| w == ["ext", "family"]) {
        return true;
    }
    // Proxy credentials by key shape.
    if has("proxy") && ["user", "username", "login"].iter().any(|word| has(word)) {
        return true;
    }
    false
}

/// Config-key judgement: credential material, security
/// posture, or any credential stem in a topic position a
/// config could weaken through (`password.policy`,
/// `auth.method`, `token.count` restrict in config even
/// though their audit prose is exact). Benign twins with a
/// topic twin (`session.timeout`, `cookie.banner`,
/// `sticky_keys`, `keyboard`) stay exportable/importable.
/// Over-budget keys fail closed, judged by length first.
pub fn is_sensitive_key(key: &str) -> bool {
    if key.len() > MAX_IDENTITY_BYTES {
        return true;
    }
    let segments = key_segments(key);
    if credential_name_segments(&segments) || posture_segments(&segments) {
        return true;
    }
    // Credential stem anywhere else in a config key restricts,
    // except the benign topic twins above.
    segments.iter().enumerate().any(|(i, seg)| {
        if !credential_segment_core(seg) {
            return false;
        }
        let prev = i.checked_sub(1).map(|p| segments[p].as_str());
        if form_in(&segment_forms(seg), &["key"])
            && prev.is_some_and(|p| BENIGN_KEY_MODIFIERS.contains(&p))
        {
            return false;
        }
        // session.timeout / cookie.banner style twins: only
        // the named benign weak-stem topics stay config-
        // exportable; other topic positions (`auth.method`,
        // `basic.settings`) still restrict in config.
        if weak_segment(seg)
            && segments.get(i + 1).is_some_and(|next| {
                matches!(
                    (seg.as_str(), next.as_str()),
                    (
                        "session",
                        "timeout" | "mins" | "minutes" | "count" | "banner"
                    ) | ("cookie", "banner" | "recipe" | "recipes")
                        | ("pass", "through")
                        | ("pin", "drop")
                        | ("key", "layout" | "feature" | "board")
                )
            })
        {
            return false;
        }
        true
    })
}

/// A value that embeds credentials in a URL
/// (`scheme://user:pass@host`, `scheme://token@host`) is
/// sensitive whatever key holds it. Judged on a normalized
/// copy: encoded joiners decoded, invisible/control padding
/// dropped as joiners, backslashes as slashes, fullwidth and
/// confusable scheme spellings folded, so an encoded or
/// padded spelling cannot launder userinfo. Over-budget
/// values fail closed rather than claiming the unscanned
/// tail is clean.
pub fn value_has_url_credentials(value: &str) -> bool {
    if value.len() > 16 * 1024 {
        return true;
    }
    let decoded = decode_encoded_joiners(value, false);
    let normalized: String = decoded
        .chars()
        .filter(|c| *c != JOINER_SENTINEL && !is_joiner_char(*c) && !is_combining_mark(*c))
        .map(|c| {
            if c == '\\' {
                '/'
            } else if c.is_ascii() {
                c
            } else {
                fold_key_char(c).unwrap_or(c)
            }
        })
        .collect();
    let mut rest = normalized.as_str();
    while let Some(pos) = rest.find('/') {
        // Authority introducers by category: a slash run
        // (`//`, and backslash spellings normalized to it)
        // at a boundary, or a scheme colon with a single
        // slash/backslash (`https:/token@host`,
        // `https:\token@host` before normalization).
        let run = rest[pos..].len() - rest[pos..].trim_start_matches('/').len();
        let before = &rest[..pos];
        let boundary = before.is_empty()
            || before.ends_with(':')
            || before.ends_with(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | '(' | '[' | '{' | '=' | '<')
            });
        let after = &rest[pos + run..];
        if boundary {
            // Authority ends only at whitespace, slash
            // (backslashes normalized above), `?`, `#`, or
            // a quote/angle prose delimiter. Comma,
            // semicolon, closing paren/bracket/brace, and
            // apostrophe are valid inside userinfo and
            // never terminate it.
            let authority = after
                .split(['/', '?', '#', ' ', '\t', '"', '<', '>'])
                .next()
                .unwrap_or("");
            // Userinfo is everything before the last '@' in
            // the authority; a bare host never contains one,
            // and an empty userinfo (`//@host`) is no secret.
            if authority.rfind('@').is_some_and(|at| at > 0) {
                return true;
            }
        }
        rest = after;
    }
    false
}

/// Redact credential material in audit/history detail as one
/// judgement class: credential-key assignments (glued, spaced,
/// split across words, whitespace-joined, encoded or leet
/// spelled), bearer/basic markers, and URL userinfo. A key is
/// credential material by the shared segment judgement, so
/// benign secretary/tokenizer/pinpoint/author/authentic/
/// passage assignments, session-timeout and cookie-banner
/// prose, require-password flags and password-policy prose
/// stay exact. An assignment value runs to the end of the
/// detail or a real delimiter, whatever its word shapes, so a
/// multi-word passphrase is eaten whole (pinned fail-closed
/// boundary).
/// Generative credential-position shield, one judgement in
/// every sink: a credential key/marker however spelled —
/// separator-split (`pass~word`, `bea*rer`, `pass/word`),
/// joiner/combining-split with dropped material of any
/// length, leet (`pa$$word`, `b3arer`), accented/confusable
/// folded — followed by a separator run of any length or
/// encoding depth (glued/assignment/whitespace separators,
/// entity/percent/backslash spellings, a literal redacted
/// marker used as a shield) and a value, rewrites to the
/// canonical `key=value` spelling the redactor already
/// judges, so display, contains, capped, history, export,
/// and argv sinks cannot diverge over spelling. Benign
/// topic/flag/copula/weak-prose values keep their prose
/// judgement and stay byte-exact, as do benign bearers
/// (keyboard, author, tokenizer, secretary, passage).
/// Linear: each candidate folds at most a bounded key
/// prefix, dropped runs are skipped whole, and a failed
/// candidate advances one character.
fn generative_credential_shield(text: &str) -> String {
    // Three linear passes over the same judgement: leet
    // symbols as letters (`pa$$word`, `p@ssword`), leet
    // symbols as split separators (`pass$word`,
    // `bea!rer`), then leet symbols as the vowel they
    // stand for (`b@arer`). Either spelling of the key or
    // marker judges; benign text canonicalizes to prose in
    // both and the caller returns the original byte-exact.
    let first = generative_credential_shield_pass(text, 0);
    let second = generative_credential_shield_pass(&first, 1);
    let third = generative_credential_shield_pass(&second, 2);
    // Mode 3: digits as split separators, so a circled or
    // plain digit splitting the key (`pass1word` from a
    // circled-digit spelling) folds whole; leet-digit
    // keys (`p455word`) already judged in earlier modes.
    generative_credential_shield_pass(&third, 3)
}

fn generative_credential_shield_pass(text: &str, leet_mode: u8) -> String {
    const TOPIC: &[&str] = &[
        "policy",
        "policies",
        "rules",
        "count",
        "menu",
        "status",
        "settings",
        "recipe",
        "recipes",
        "guide",
        "help",
        "info",
        "page",
        "expiry",
        "timeout",
        "limit",
        "banner",
        "through",
        "feature",
        "drop",
        "location",
        "ring",
        "changed",
        "updated",
        "expired",
        "required",
        "layout",
        "method",
        "methods",
        "type",
        "kind",
        "mode",
        "length",
        "complexity",
        "enabled",
        "disabled",
        "name",
        "features",
    ];
    const FLAG: &[&str] = &[
        "true", "false", "yes", "no", "on", "off", "enabled", "disabled", "required", "optional",
        "none", "null", "unset", "never", "always",
    ];
    const EXACT: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "passcode",
        "passkey",
        "pincode",
        "otpcode",
        "authcode",
        "recoverycode",
        "secretkey",
        "accesskey",
        "privatekey",
        "apikey",
        "authkey",
        "credential",
        "credentials",
        "authorization",
        "cookie",
        "session",
        "token",
        "secret",
        "pass",
        "pin",
        "pwd",
        "auth",
        "otp",
        "mnemonic",
        "mfa",
        "2fa",
        "basic",
        "key",
        "bearer",
    ];
    const MATERIAL: &[&str] = &[
        "hash", "value", "key", "code", "token", "secret", "id", "data", "field", "header",
        "digest", "salt", "cookie", "session", "entry", "material", "store", "pair", "ring",
        "file", "phrase",
    ];
    fn combining(c: char) -> bool {
        matches!(c,
            '\u{0300}'..='\u{036f}' | '\u{0483}'..='\u{0489}'
            | '\u{0591}'..='\u{05bd}' | '\u{05bf}'
            | '\u{05c1}'..='\u{05c2}' | '\u{05c4}'..='\u{05c7}'
            | '\u{0610}'..='\u{061a}' | '\u{064b}'..='\u{065f}'
            | '\u{0670}' | '\u{06d6}'..='\u{06dc}'
            | '\u{06df}'..='\u{06e4}' | '\u{06e7}'..='\u{06e8}'
            | '\u{06ea}'..='\u{06ed}' | '\u{0711}'
            | '\u{0730}'..='\u{074a}' | '\u{07a6}'..='\u{07b0}'
            | '\u{07eb}'..='\u{07f3}' | '\u{0816}'..='\u{082d}'
            | '\u{0859}'..='\u{085b}' | '\u{08d3}'..='\u{0902}'
            | '\u{0e31}' | '\u{0e34}'..='\u{0e3a}'
            | '\u{0e47}'..='\u{0e4e}' | '\u{1ab0}'..='\u{1aff}'
            | '\u{1dc0}'..='\u{1dff}' | '\u{20d0}'..='\u{20ff}'
            | '\u{2cef}'..='\u{2cf1}' | '\u{2de0}'..='\u{2dff}'
            | '\u{302a}'..='\u{302f}' | '\u{3099}'..='\u{309a}'
            | '\u{a66f}'..='\u{a672}' | '\u{a674}'..='\u{a67d}'
            | '\u{a69e}'..='\u{a69f}' | '\u{a6f0}'..='\u{a6f1}'
            | '\u{a8e0}'..='\u{a8f1}' | '\u{a926}'..='\u{a92d}'
            | '\u{a947}'..='\u{a951}' | '\u{fb1e}'
            | '\u{fe20}'..='\u{fe2f}' | '\u{101fd}'
            | '\u{102e0}' | '\u{10376}'..='\u{1037a}'
            | '\u{10a01}'..='\u{10a0f}' | '\u{1d165}'..='\u{1d169}'
            | '\u{1d16d}'..='\u{1d172}' | '\u{1d17b}'..='\u{1d182}'
            | '\u{1d185}'..='\u{1d18b}' | '\u{1d1aa}'..='\u{1d1ad}'
            | '\u{1d242}'..='\u{1d244}' | '\u{1da00}'..='\u{1daaf}'
            | '\u{1e000}'..='\u{1e02a}' | '\u{1e130}'..='\u{1e136}'
            | '\u{e0100}'..='\u{e01ef}')
    }
    fn dropped(c: char) -> bool {
        c == JOINER_SENTINEL || is_joiner_char(c) || combining(c)
    }
    fn folded_letter(c: char, leet_mode: u8) -> Option<char> {
        // Mode 2 folds leet symbols to `e` (`b@arer` is
        // bearer with the symbol standing for the vowel);
        // modes 0/1 keep the a/s/i spellings (`p@ssword`,
        // `pa$$word`) and separator split respectively.
        if leet_mode == 2 && matches!(c, '@' | '$' | '!') {
            return Some('e');
        }
        if leet_mode == 3 && c.is_ascii_digit() {
            return None;
        }
        match c {
            '@' => Some('a'),
            '$' => Some('s'),
            '!' => Some('i'),
            '3' => Some('e'),
            '4' => Some('a'),
            '0' => Some('o'),
            '5' => Some('s'),
            '7' => Some('t'),
            '8' => Some('b'),
            _ => fold_key_char(c),
        }
    }
    // Length of an encoded separator spelling at `at`
    // (entity, percent, or backslash escape), whatever it
    // decodes to and however deep the encoding chain runs:
    // a chained spelling is consumed whole in one scan.
    fn encoded_sep_len(chars: &[char], at: usize) -> Option<usize> {
        // Chain state: what the last decoded level spelled.
        // An encoded ampersand/percent/backslash introduces
        // the next level's body directly (`&amp;ast;`,
        // `&#38;#42;`, `%26amp;ast;`, `&percnt;2A`), so any
        // encoding depth consumes whole in one linear scan
        // and no leftover entity body can pose as the value.
        #[derive(Clone, Copy, PartialEq)]
        enum Level {
            Introducer,
            Amp,
            Percent,
            Backslash,
            Done,
        }
        fn level_of(c: char) -> Level {
            match c {
                '&' => Level::Amp,
                '%' => Level::Percent,
                '\\' => Level::Backslash,
                _ => Level::Done,
            }
        }
        fn entity_body(chars: &[char], at: usize) -> Option<(usize, Level)> {
            let mut j = at;
            let level = if chars.get(j) == Some(&'#') {
                j += 1;
                let radix = if matches!(chars.get(j), Some('x' | 'X')) {
                    j += 1;
                    16
                } else {
                    10
                };
                let start = j;
                while j < chars.len() && j - start < 8 && chars[j].is_digit(radix) {
                    j += 1;
                }
                if j == start {
                    return None;
                }
                let code: String = chars[start..j].iter().collect();
                u32::from_str_radix(&code, radix)
                    .ok()
                    .and_then(char::from_u32)
                    .map(level_of)
                    .unwrap_or(Level::Done)
            } else {
                let start = j;
                while j < chars.len() && j - start < 16 && chars[j].is_ascii_alphanumeric() {
                    j += 1;
                }
                if j == start {
                    return None;
                }
                let name: String = chars[start..j]
                    .iter()
                    .collect::<String>()
                    .to_ascii_lowercase();
                match name.as_str() {
                    "amp" => Level::Amp,
                    "percnt" => Level::Percent,
                    "bsol" => Level::Backslash,
                    _ => Level::Done,
                }
            };
            if chars.get(j) != Some(&';') {
                return None;
            }
            Some((j + 1, level))
        }
        fn percent_body(chars: &[char], at: usize) -> Option<(usize, Level)> {
            let hex = chars.get(at..at + 2)?;
            if !hex.iter().all(|h| h.is_ascii_hexdigit()) {
                return None;
            }
            let code: String = hex.iter().collect();
            let byte = u8::from_str_radix(&code, 16).ok()?;
            Some((at + 2, level_of(byte as char)))
        }
        fn escape_body(chars: &[char], at: usize) -> Option<(usize, Level)> {
            let width = match chars.get(at) {
                Some('u') => 4,
                Some('x') => 2,
                _ => return None,
            };
            let hex = chars.get(at + 1..at + 1 + width)?;
            if !hex.iter().all(|h| h.is_ascii_hexdigit()) {
                return None;
            }
            let code: String = hex.iter().collect();
            let level = u32::from_str_radix(&code, 16)
                .ok()
                .and_then(char::from_u32)
                .map(level_of)
                .unwrap_or(Level::Done);
            Some((at + 1 + width, level))
        }
        let mut i = at;
        let mut level = Level::Introducer;
        let mut consumed_any = false;
        loop {
            let next = match level {
                Level::Introducer => match chars.get(i) {
                    Some('&' | '\u{f0026}') => entity_body(chars, i + 1),
                    Some('%') => percent_body(chars, i + 1),
                    Some('\\') => escape_body(chars, i + 1),
                    _ => None,
                },
                Level::Amp => entity_body(chars, i),
                Level::Percent => percent_body(chars, i),
                Level::Backslash => escape_body(chars, i),
                Level::Done => None,
            };
            match next {
                Some((end, next_level)) => {
                    i = end;
                    level = next_level;
                    consumed_any = true;
                }
                None => break,
            }
        }
        consumed_any.then_some(i - at)
    }
    // A planted redacted-marker variant, however spelled,
    // bracketed, split, or padded with junk inside its
    // brackets (`[redactedx]`, `[xredacted]`, `[redact]`,
    // `[redact ed]`, `[r-e-d-a-c-t-e-d]`, bare
    // `redacted`/`redact` split by joiners): shield
    // material, never the value, so the real value after
    // it still judges. Returns the length consumed.
    fn marker_variant_len(
        chars: &[char],
        at: usize,
        cache: &mut Vec<Option<Option<(usize, bool)>>>,
    ) -> Option<(usize, bool)> {
        fn folded_ascii(c: char) -> Option<char> {
            // Leet/accented marker spellings fold like the
            // plain marker (`[r3dacted]`, `[rédacted]`
            // behind a junk word judge through the closing
            // bracket, never shield the value after it).
            match c {
                '@' => Some('a'),
                '$' => Some('s'),
                '!' => Some('i'),
                '3' => Some('e'),
                '4' => Some('a'),
                '0' => Some('o'),
                '5' => Some('s'),
                '7' => Some('t'),
                '8' => Some('b'),
                _ => fold_key_char(c).filter(|letter| letter.is_ascii_alphabetic()),
            }
        }
        if at > chars.len() {
            return None;
        }
        if let Some(cached) = cache[at] {
            return cached;
        }
        // No scan bound may leak: bracket content, bare
        // marker segments, and junk before a marker are
        // scanned however long they run, and every position
        // a failed scan proves clean is cached, so total
        // work stays linear in the text (a bracket, bearer,
        // or prose flood never rescans its own tail).
        let mut opening_positions: Vec<usize> = Vec::new();
        let mut i = at;
        let mut bracketed = false;
        while matches!(chars.get(i), Some('[' | '<' | '(' | '{')) {
            bracketed = true;
            opening_positions.push(i);
            i += 1;
            while matches!(chars.get(i), Some(' ')) || chars.get(i).is_some_and(|c| dropped(*c)) {
                i += 1;
            }
        }
        if bracketed {
            // Bracketed content: any junk/split spelling
            // whose letters contain the marker consumes
            // through the closing bracket, however much
            // junk pads it on either side. Only the last
            // eight letters are kept, so the scan is linear
            // with bounded memory.
            let mut tail = String::new();
            let mut found = false;
            let mut inner_positions: Vec<usize> = Vec::new();
            let mut j = i;
            while j < chars.len() {
                let c = chars[j];
                if matches!(c, ']' | '>' | ')' | '}') {
                    let result = found.then_some((j + 1 - at, false));
                    if result.is_none() {
                        // Inner brackets see a subset of the
                        // same letters before the same closing
                        // bracket, so they are clean too.
                        for pos in inner_positions.into_iter().chain(opening_positions) {
                            cache[pos] = Some(None);
                        }
                    }
                    cache[at] = Some(result);
                    return result;
                }
                if matches!(c, '[' | '<' | '(' | '{') {
                    inner_positions.push(j);
                }
                if let Some(letter) = folded_ascii(c) {
                    tail.push(letter);
                    if tail.len() > 8 {
                        tail.remove(0);
                    }
                    if tail.contains("redact") {
                        found = true;
                    }
                }
                j += 1;
            }
            // No closing bracket: fall through to the bare
            // scan, which leaves a glued suffix as value.
        }
        // Bare marker: one alphanumeric run containing the
        // marker, or the marker split across segments by
        // any separator (`re dacted`, `r-e-d-a-c-t-e-d`),
        // with junk of any length glued before it. Only
        // the last seven collected letters carry across a
        // segment, so a long junk segment is searched once
        // and never rescanned as the collected run grows.
        let mut pos = i;
        let mut prev_tail = String::new();
        let mut segment_starts: Vec<usize> = Vec::new();
        loop {
            segment_starts.push(pos);
            let seg_start = pos;
            let mut segment = String::new();
            while pos < chars.len() {
                let c = chars[pos];
                if dropped(c) {
                    pos += 1;
                    continue;
                }
                if c.is_alphanumeric() {
                    segment.push(folded_ascii(c).unwrap_or('x'));
                    pos += 1;
                } else {
                    break;
                }
            }
            if pos == seg_start {
                for start in segment_starts.into_iter().chain(opening_positions) {
                    cache[start] = Some(None);
                }
                cache[at] = Some(None);
                return None;
            }
            let combined = format!("{prev_tail}{segment}");
            for marker in ["redacted", "redact"] {
                if let Some(found) = combined.find(marker) {
                    if found + marker.len() <= prev_tail.len() {
                        // The marker completed in an earlier
                        // segment and this segment is the
                        // following value (`redact policy`
                        // judged after deferring for a possible
                        // `redacted` completion): shield ends
                        // where this segment starts.
                        // A lone continuation fragment
                        // (`redact e hunter`) is shield junk
                        // when a real value follows it, never
                        // the judged value with the secret
                        // tailing behind it.
                        let fragment = segment == "e" || segment.starts_with("ed");
                        let mut after = pos;
                        while after < chars.len() && !chars[after].is_alphanumeric() {
                            after += 1;
                        }
                        let result = if fragment && after < chars.len() {
                            Some((pos - at, true))
                        } else {
                            Some((seg_start - at, false))
                        };
                        cache[at] = Some(result);
                        return result;
                    }
                    if marker == "redact" && found + marker.len() == combined.len() {
                        // A split marker may still complete
                        // to `redacted` in the next segment
                        // (`r-e-d-a-c-t-e-d hunter`): defer
                        // to the continuation below instead
                        // of stopping at `redact` and leaving
                        // the final fragment as the judged
                        // value with the secret tailing. With
                        // no next segment the continuation
                        // returns clean and the caller falls
                        // back to the shorter marker through
                        // the value judgement.
                        let mut peek = pos;
                        while peek < chars.len() && !chars[peek].is_alphanumeric() {
                            peek += 1;
                        }
                        let mut next_segment = String::new();
                        while peek < chars.len() && chars[peek].is_alphanumeric() {
                            next_segment.push(folded_ascii(chars[peek]).unwrap_or('x'));
                            peek += 1;
                        }
                        if next_segment.starts_with("ed") {
                            break;
                        }
                        if next_segment == "e" {
                            // The completion may itself be
                            // split (`r-e-d-a-c-t-e-d hunter`):
                            // consume through the segment
                            // completing `ed`, or the lone
                            // fragment as shield junk when a
                            // real value follows it.
                            let first_end = peek;
                            let mut second_start = peek;
                            while second_start < chars.len()
                                && !chars[second_start].is_alphanumeric()
                            {
                                second_start += 1;
                            }
                            let mut second_end = second_start;
                            let mut second_segment = String::new();
                            while second_end < chars.len() && chars[second_end].is_alphanumeric() {
                                second_segment.push(folded_ascii(chars[second_end]).unwrap_or('x'));
                                second_end += 1;
                            }
                            if second_segment == "d" {
                                let result = Some((second_end - at, false));
                                cache[at] = Some(result);
                                return result;
                            }
                            if second_segment.starts_with('d') {
                                let mut after = second_end;
                                while after < chars.len() && !chars[after].is_alphanumeric() {
                                    after += 1;
                                }
                                let result = if after < chars.len() {
                                    Some((second_end - at, true))
                                } else {
                                    Some((second_start + 1 - at, false))
                                };
                                cache[at] = Some(result);
                                return result;
                            }
                            let mut after = first_end;
                            while after < chars.len() && !chars[after].is_alphanumeric() {
                                after += 1;
                            }
                            if after < chars.len() {
                                let result = Some((first_end - at, true));
                                cache[at] = Some(result);
                                return result;
                            }
                        }
                    }
                    // Marker complete. The marker cannot end
                    // inside the carried tail (it would have
                    // completed in the previous segment), so
                    // its end letter is in this segment. A
                    // glued suffix in the same segment is
                    // shield junk only when a real value
                    // follows the segment (`redactedx hunter`
                    // judges hunter, never the suffix alone
                    // with hunter tailing in clear); with no
                    // following value the suffix stays the
                    // value and judges as itself. Suffix junk
                    // is never benign prose, so a benign word
                    // after it cannot launder the suffix.
                    let end_letter = found + marker.len() - 1 - prev_tail.len();
                    let mut seen = 0usize;
                    let mut end = pos;
                    for (offset, c) in chars[seg_start..pos].iter().enumerate() {
                        if c.is_alphanumeric() {
                            if seen == end_letter {
                                end = seg_start + offset + 1;
                                break;
                            }
                            seen += 1;
                        }
                    }
                    let mut suffix_junk = false;
                    if end < pos {
                        let mut after = pos;
                        while after < chars.len() && !chars[after].is_alphanumeric() {
                            after += 1;
                        }
                        if after < chars.len() {
                            end = pos;
                            suffix_junk = true;
                        }
                    }
                    let result = Some((end - at, suffix_junk));
                    cache[at] = Some(result);
                    return result;
                }
            }
            // Continue only while a suffix of what was
            // collected can still complete the marker
            // across a split; otherwise this is prose.
            // There is no collected-length bound: junk
            // before the completing letters fails closed
            // however long it runs.
            let completable = (1..="redacted".len()).any(|keep| {
                combined.len() >= keep
                    && keep < "redacted".len()
                    && "redacted".starts_with(&combined[combined.len() - keep..])
            });
            if !completable {
                // A marker starting at any later segment
                // would be a substring of the collected run
                // and would have completed here, so every
                // visited segment start is clean.
                for start in segment_starts.into_iter().chain(opening_positions) {
                    cache[start] = Some(None);
                }
                cache[at] = Some(None);
                return None;
            }
            prev_tail = combined[combined.len().saturating_sub(7)..].to_string();
            // Skip one split run (never a clause/assignment
            // boundary) and take the next segment.
            let split_start = pos;
            while pos < chars.len() {
                let c = chars[pos];
                if dropped(c) || c == ' ' || matches!(c, '.' | '-' | '_') {
                    pos += 1;
                } else if let Some(len) = encoded_sep_len(chars, pos) {
                    pos += len;
                } else {
                    break;
                }
            }
            if pos == split_start || pos >= chars.len() {
                for start in segment_starts.into_iter().chain(opening_positions) {
                    cache[start] = Some(None);
                }
                cache[at] = Some(None);
                return None;
            }
        }
    }
    // Separator run after a key/marker: whitespace, dropped
    // material, glued/assignment punctuation, encoded
    // spellings of any depth, planted-marker variants, and
    // junk glued before a marker, in any mixture or
    // repetition. Returns (end, saw assignment separator,
    // saw any separator, saw glued separator, consumed
    // alphanumeric junk before a marker).
    fn separator_run(
        chars: &[char],
        at: usize,
        marker_cache: &mut Vec<Option<Option<(usize, bool)>>>,
        junk_cache: &mut Vec<Option<Option<usize>>>,
        bracket_cache: &mut Vec<Option<Option<usize>>>,
    ) -> (usize, bool, bool, bool, bool) {
        // Junk segments before a marker (`bearerx.y[redacted]`,
        // `bearerx [redacted]`, a long junk run glued to the
        // marker) are shield material only when a real value
        // follows the marker; otherwise the junk is the
        // value and judges as itself. Segment count is
        // unbounded in effect: the scan runs until the
        // marker or a genuine prose boundary however many
        // segments that takes, and every visited segment
        // start caches the same verdict, so a prose or
        // bearer flood is scanned once in total, never
        // rescanned per candidate.
        fn junk_marker_len(
            chars: &[char],
            at: usize,
            marker_cache: &mut Vec<Option<Option<(usize, bool)>>>,
            junk_cache: &mut Vec<Option<Option<usize>>>,
        ) -> Option<usize> {
            if at > chars.len() {
                return None;
            }
            if let Some(cached) = junk_cache[at] {
                return cached;
            }
            let mut pos = at;
            let mut starts: Vec<usize> = Vec::new();
            let result = loop {
                starts.push(pos);
                while pos < chars.len() && chars[pos].is_alphanumeric() {
                    pos += 1;
                }
                // Separator material before the marker,
                // stopping at an opening bracket so a
                // bracketed marker judges through its
                // closing bracket however spelled inside
                // (`qq [r-e-d-a-c-t-e-d] hunter`,
                // `qq [redactedx] hunter`): consuming the
                // bracket as a plain separator and judging
                // the marker bare would leave the split or
                // suffixed tail as the judged value with
                // the real secret visible behind it.
                let sep_start = pos;
                while pos < chars.len() {
                    let c = chars[pos];
                    if dropped(c) || matches!(c, ' ' | '.' | '-' | '_') {
                        pos += 1;
                    } else if let Some(len) = encoded_sep_len(chars, pos) {
                        pos += len;
                    } else {
                        break;
                    }
                }
                if let Some((len, _)) = marker_variant_len(chars, pos, marker_cache) {
                    let mut after = pos + len;
                    while after < chars.len() {
                        let c = chars[after];
                        if dropped(c) || !c.is_alphanumeric() {
                            after += 1;
                        } else {
                            break;
                        }
                    }
                    break (after < chars.len()).then_some(pos + len - at);
                }
                if pos == sep_start || !chars.get(pos).is_some_and(|c| c.is_alphanumeric()) {
                    break None;
                }
            };
            for start in starts {
                junk_cache[start] = Some(result.map(|len| len - (start - at)));
            }
            junk_cache[at] = Some(result);
            result
        }
        // A bracketed junk segment (`bearer [junk] hunter`,
        // `(junk)`, `{junk}`, long filler) is shield
        // material only when a real value follows its
        // closing bracket; otherwise the junk is the value
        // and judges as itself. Junk never shields: the
        // segment is skipped whole and the next value
        // judges. A scan that finds no closing bracket at
        // all caches every opening it visited, so a
        // repeated `bearer [` flood is scanned once.
        fn bracket_junk_len(
            chars: &[char],
            at: usize,
            bracket_cache: &mut Vec<Option<Option<usize>>>,
        ) -> Option<usize> {
            if let Some(cached) = bracket_cache[at] {
                return cached;
            }
            let mut depth = 0usize;
            let mut openings: Vec<usize> = Vec::new();
            let mut saw_closing = false;
            let mut j = at;
            while j < chars.len() {
                let c = chars[j];
                if matches!(c, '[' | '<' | '(' | '{') {
                    depth += 1;
                    openings.push(j);
                } else if matches!(c, ']' | '>' | ')' | '}') {
                    saw_closing = true;
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        let mut after = j + 1;
                        while after < chars.len() && !chars[after].is_alphanumeric() {
                            after += 1;
                        }
                        let result = (after < chars.len()).then_some(j + 1 - at);
                        bracket_cache[at] = Some(result);
                        return result;
                    }
                }
                j += 1;
            }
            if !saw_closing {
                for pos in openings {
                    bracket_cache[pos] = Some(None);
                }
            }
            bracket_cache[at] = Some(None);
            None
        }
        let mut i = at;
        let mut assignment = false;
        let mut any = false;
        let mut glued = false;
        let mut junk = false;
        let mut last_marker = false;
        loop {
            let Some(&c) = chars.get(i) else { break };
            if dropped(c) || c == ' ' {
                i += 1;
                any = true;
            } else if let Some((len, suffix_junk)) = marker_variant_len(chars, i, marker_cache) {
                i += len;
                any = true;
                glued = true;
                junk |= suffix_junk;
                last_marker = true;
            } else if ('\u{f0000}'..='\u{f007f}').contains(&c) {
                // An encoded punctuation sentinel is a
                // separator step; an encoded ampersand
                // consumes its entity chain whole.
                if let Some(len) = encoded_sep_len(chars, i) {
                    i += len;
                } else {
                    i += 1;
                }
                any = true;
                glued = true;
                // Separator spelling never closes marker
                // judgement: the marker state survives
                // every separator step, so the segment
                // after a judged marker is skipped as
                // junk whenever a value follows it,
                // however the separator is spelled.
            } else if matches!(c, '[' | '<' | '(' | '{')
                && bracket_junk_len(chars, i, bracket_cache).is_some()
                && !(i == at
                    && matches!(chars.get(i + 1..i + 3), Some(['s', ']' | '>' | ')' | '}']))
                    || i == at
                        && matches!(
                            chars.get(i + 1..i + 4),
                            Some(['e', 's', ']' | '>' | ')' | '}'])
                        ))
            {
                // A glued plural bracket (`key(s) stored-only`)
                // is benign prose, not a junk segment; a
                // spaced or longer bracketed segment after a
                // judged key/marker is junk and never shields.
                i += bracket_junk_len(chars, i, bracket_cache).unwrap_or(0);
                any = true;
                glued = true;
                junk = true;
                last_marker = true;
            } else if matches!(c, '.' | '-' | '_') {
                // Label joiners are separator steps only
                // around a planted marker
                // (`password.[redacted].hunter`,
                // `bearer.redacted.hunter`); elsewhere they
                // stay label material (`session.timeout`).
                // After a judged marker a joiner is a
                // separator step whatever follows it --
                // a value segment, a space, or more
                // separator material in any mixture or
                // repetition (`bearer [redacted] . policy
                // hunter`) -- and it preserves the marker
                // state like every other separator step.
                let after = i + 1;
                if last_marker {
                    i = after;
                    any = true;
                    glued = true;
                } else if marker_variant_len(chars, after, marker_cache).is_some()
                    || junk_marker_len(chars, after, marker_cache, junk_cache).is_some()
                    || bracket_junk_len(chars, after, bracket_cache).is_some()
                {
                    i = after;
                    any = true;
                    glued = true;
                } else {
                    break;
                }
            } else if !c.is_alphanumeric() {
                // Any punctuation/symbol separator step, not
                // a finite glued list: a spaced entity that
                // decoded to `;`/`,`/`)`/`]`/`}`/`>` or a
                // literal quote/bracket/brace separator
                // judges like the glued twin.
                // An encoded spelling starting here is
                // consumed whole; a bare separator char is
                // one step of the run.
                if let Some(len) = encoded_sep_len(chars, i) {
                    i += len;
                } else {
                    assignment |= matches!(c, '=' | ':');
                    i += 1;
                }
                any = true;
                glued = true;
                // Marker state preserved across the
                // punctuation step (see the encoded
                // step above): `bearer [redacted],
                // policy hunter` judges like the
                // space-spelled twin, never as benign
                // prose with the value echoing behind it.
            } else if let Some((len, suffix_junk)) = marker_variant_len(chars, i, marker_cache) {
                // A bare planted marker starting the value
                // (`bearer r-e-d-a-c-t-e-d hunter`,
                // `bearer redactedx hunter`) is shield
                // material however split or suffixed; the
                // real value after it judges, never the
                // first fragment with the secret tailing.
                i += len;
                any = true;
                glued = true;
                junk |= suffix_junk;
                last_marker = true;
            } else if last_marker && {
                // Bare junk after a judged marker
                // (`bearer [redacted] x hunter`,
                // `bearer [redacted]x hunter`) is skipped
                // when a real value follows it; with no
                // following value the segment is the value
                // and judges as itself.
                let mut seg_end = i;
                while seg_end < chars.len()
                    && (chars[seg_end].is_alphanumeric() || dropped(chars[seg_end]))
                {
                    seg_end += 1;
                }
                let mut after = seg_end;
                while after < chars.len() && !chars[after].is_alphanumeric() {
                    after += 1;
                }
                if seg_end > i && after < chars.len() {
                    i = seg_end;
                    true
                } else {
                    false
                }
            } {
                any = true;
                glued = true;
                junk = true;
            } else if let Some(len) = junk_marker_len(chars, i, marker_cache, junk_cache) {
                i += len;
                any = true;
                glued = true;
                junk = true;
                last_marker = true;
            } else {
                break;
            }
        }
        (i, assignment, any, glued, junk)
    }
    fn folded_value(chars: &[char], at: usize, leet_mode: u8) -> (String, usize) {
        let mut folded = String::new();
        let mut i = at;
        while i < chars.len() && folded.len() < 32 {
            let c = chars[i];
            if dropped(c) {
                i += 1;
                continue;
            }
            // A non-folding alphanumeric (circled digit,
            // fraction, foreign letter) inside a value is
            // split material, never a shield: the letters
            // around it still judge (`password ①hunter`).
            if c.is_alphanumeric()
                && (!c.is_ascii_alphanumeric() || leet_mode == 3)
                && folded_letter(c, leet_mode).is_none_or(|letter| letter.is_ascii_digit())
            {
                i += 1;
                continue;
            }
            match folded_letter(c, leet_mode) {
                Some(letter) if c.is_alphanumeric() || matches!(c, '@' | '$' | '!') => {
                    folded.push(letter);
                    i += 1;
                }
                _ => break,
            }
        }
        (folded, i)
    }

    let chars: Vec<char> = text.chars().collect();
    let mut marker_cache: Vec<Option<Option<(usize, bool)>>> = vec![None; chars.len() + 1];
    // Separator-run reach cache: end, has-space,
    // has-punct-split, has-split for the maximal
    // separator-only run starting at each position, so
    // an entity/punct flood is scanned once in total
    // and every candidate inside it jumps to the run
    // end instead of rescanning the flood tail.
    let mut split_cache: Vec<Option<(usize, bool, bool, bool)>> = vec![None; chars.len() + 1];
    let mut junk_cache: Vec<Option<Option<usize>>> = vec![None; chars.len() + 1];
    let mut bracket_cache: Vec<Option<Option<usize>>> = vec![None; chars.len() + 1];
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if dropped(c) {
            // A dropped run copies whole and never counts
            // toward any bound.
            let start = i;
            while i < chars.len() && dropped(chars[i]) {
                i += 1;
            }
            out.extend(&chars[start..i]);
            continue;
        }
        let boundary =
            i == 0 || !(chars[i - 1].is_alphanumeric() || matches!(chars[i - 1], '@' | '$' | '!'));
        if !boundary || folded_letter(c, leet_mode).is_none() || !c.is_alphanumeric() {
            out.push(c);
            i += 1;
            continue;
        }
        // Fold a bounded key prefix: letters however split
        // by dropped material or internal separators.
        // `ends[k]` is the index just past the k-th folded
        // letter; `space_split[k]` records a plain-space
        // split inside the first k letters and the folded
        // segment boundaries around it.
        let mut folded = String::new();
        let mut ends: Vec<usize> = Vec::new();
        let mut segments: Vec<(usize, usize)> = Vec::new();
        let mut punct_splits: Vec<usize> = Vec::new();
        let mut seg_start = 0usize;
        let mut j = i;
        // Split steps are bounded, but the bound fails
        // closed: an entity/punctuation flood (`&ast;`
        // repeated) is separator material with no letters,
        // so an unbounded fold scan would consume the
        // whole flood per candidate and go quadratic, yet
        // a key split by more split steps than the bound
        // (`pass` + entity flood + `word`) must still fold
        // whole. Past the bound the scan continues only
        // while the folded prefix can still complete a
        // credential identity (a suffix of it is a proper
        // prefix of a needle or material ending); a flood
        // candidate that cannot complete one stops at the
        // bound, and the few candidates that can reach a
        // flood are bounded by the folded-letter cap, so
        // total work stays linear. Dropped material never
        // counts, and a plain split run counts once, so a
        // key split by a long joiner/space run still folds
        // whole.
        let completable = |folded: &str| {
            // A one-letter suffix is a proper prefix of
            // some identity for almost every letter, so it
            // proves nothing (`ast` plus an entity flood
            // would scan forever on the strength of `t`);
            // only a suffix of two or more letters can
            // still complete a credential identity.
            folded.len() >= 2
                && (0..=folded.len() - 2).any(|at| {
                    let suffix = &folded[at..];
                    EXACT.iter().chain(MATERIAL.iter()).any(|identity| {
                        identity.len() > suffix.len() && identity.starts_with(suffix)
                    })
                })
        };
        let mut split_steps = 0usize;
        let mut prev_split = false;
        let mut completable_ok = true;
        let mut completable_stale = true;
        while folded.len() < 28 && j < chars.len() && (split_steps <= 32 || completable_ok) {
            if split_steps > 32 && completable_stale {
                completable_ok = completable(&folded);
                completable_stale = false;
                if !completable_ok {
                    break;
                }
            }
            let ch = chars[j];
            // Separator material between folded letters:
            // dropped joiners, encoded spellings of any
            // depth, encoded punctuation sentinels,
            // non-folding alphanumerics (`pass\u{2460}word`),
            // spaces, and any non-alphanumeric split
            // (`pass:word`, `pass"word`, `bea)rer`) fold
            // the key or marker identity whole; the split
            // material is never a shield, and the longest
            // judging prefix wins so no partial tail leaks
            // past the first fragment. A maximal
            // separator-only run is jumped whole through
            // the reach cache and counts once, however
            // many entities or punctuation marks it holds:
            // a key split by an entity flood still folds
            // whole, and a candidate inside the flood
            // jumps to the run end instead of rescanning
            // the flood tail, so total work stays linear.
            let split_material = dropped(ch)
                || encoded_sep_len(&chars, j).is_some()
                || ('\u{f0000}'..='\u{f007f}').contains(&ch)
                || (ch.is_alphanumeric()
                    && (!ch.is_ascii_alphanumeric() || leet_mode == 3)
                    && folded_letter(ch, leet_mode).is_none_or(|letter| letter.is_ascii_digit()))
                || ch == ' '
                || (!ch.is_alphanumeric() && (!matches!(ch, '@' | '$' | '!') || leet_mode == 1));
            if split_material {
                if folded.is_empty() {
                    break;
                }
                let (end, has_space, has_punct, has_split) = if let Some(cached) = split_cache[j] {
                    cached
                } else {
                    let mut pos = j;
                    let mut visited: Vec<(usize, bool, bool, bool)> = Vec::new();
                    let (end, mut suffix_space, mut suffix_punct, mut suffix_split) = loop {
                        if pos >= chars.len() {
                            break (pos, false, false, false);
                        }
                        if let Some(cached) = split_cache[pos] {
                            break cached;
                        }
                        let step = chars[pos];
                        let (step_len, space, punct, split) = if dropped(step) {
                            (1, false, false, false)
                        } else if let Some(len) = encoded_sep_len(&chars, pos) {
                            (len, false, true, true)
                        } else if ('\u{f0000}'..='\u{f007f}').contains(&step) {
                            (1, false, true, true)
                        } else if step.is_alphanumeric()
                            && (!step.is_ascii_alphanumeric() || leet_mode == 3)
                            && folded_letter(step, leet_mode)
                                .is_none_or(|letter| letter.is_ascii_digit())
                        {
                            (1, false, true, true)
                        } else if step == ' ' {
                            (1, true, false, true)
                        } else if !step.is_alphanumeric()
                            && (!matches!(step, '@' | '$' | '!') || leet_mode == 1)
                        {
                            (1, false, !matches!(step, '-' | '_' | '.'), true)
                        } else {
                            break (pos, false, false, false);
                        };
                        visited.push((pos, space, punct, split));
                        pos += step_len;
                    };
                    for (pos, space, punct, split) in visited.into_iter().rev() {
                        suffix_space |= space;
                        suffix_punct |= punct;
                        suffix_split |= split;
                        split_cache[pos] = Some((end, suffix_space, suffix_punct, suffix_split));
                    }
                    split_cache[j].unwrap_or((end, suffix_space, suffix_punct, suffix_split))
                };
                if has_space && folded.len() > seg_start {
                    segments.push((seg_start, folded.len()));
                    seg_start = folded.len();
                }
                if has_punct {
                    punct_splits.push(folded.len());
                }
                if has_split {
                    if !prev_split {
                        split_steps += 1;
                    }
                    prev_split = true;
                }
                j = end;
                continue;
            }
            match folded_letter(ch, leet_mode) {
                Some(letter) if ch.is_alphanumeric() || matches!(ch, '@' | '$' | '!') => {
                    folded.push(letter);
                    completable_stale = true;
                    prev_split = false;
                    j += 1;
                    ends.push(j);
                }
                _ => break,
            }
        }
        if folded.len() > seg_start {
            segments.push((seg_start, folded.len()));
        }
        // Longest judging prefix first, so a separator-split
        // key (`pass~word~value`) judges whole and never
        // leaks the tail past its first fragment.
        let mut handled = false;
        for prefix_len in (3..=folded.len()).rev() {
            let prefix = &folded[..prefix_len];
            // Prefilter before the segment judgement: a
            // judging prefix is exact or ends in a needle,
            // material, or compound ending, so a separator
            // flood candidate never rejudges every prefix.
            const ENDINGS: &[&str] = &[
                "password",
                "passwd",
                "passphrase",
                "passcode",
                "passkey",
                "credential",
                "credentials",
                "authorization",
                "cookie",
                "session",
                "token",
                "secret",
                "mnemonic",
                "bearer",
                "basic",
                "key",
                "code",
                "phrase",
                "pwd",
                "otp",
                "auth",
                "mfa",
                "2fa",
                "hash",
                "value",
                "id",
                "data",
                "field",
                "header",
                "digest",
                "salt",
                "entry",
                "material",
                "store",
                "pair",
                "ring",
                "file",
            ];
            if !EXACT.contains(&prefix)
                && !(ENDINGS.iter().any(|ending| prefix.ends_with(ending))
                    && credential_name(prefix))
            {
                continue;
            }
            // A plain-space split joins only an exact
            // needle/marker, a stem plus material word, or
            // a label ending in a needle (`user password`);
            // two benign words gluing into a key ending
            // (`unknown key`, `banana hockey`) never join.
            let space_segments: Vec<&(usize, usize)> = segments
                .iter()
                .filter(|(start, _)| *start < prefix_len)
                .collect();
            if space_segments.len() > 1 {
                let last = space_segments[space_segments.len() - 1];
                let last_word = &folded[last.0..prefix_len.min(last.1)];
                let first_word = &folded[space_segments[0].0..space_segments[0].1];
                let stem_material = MATERIAL.contains(&last_word)
                    && matches!(
                        first_word,
                        "api"
                            | "private"
                            | "public"
                            | "verification"
                            | "seed"
                            | "reset"
                            | "backup"
                            | "master"
                            | "ssh"
                            | "gpg"
                            | "encryption"
                            | "signing"
                            | "recovery"
                            | "security"
                            | "login"
                            | "confirmation"
                            | "factor"
                            | "host"
                            | "device"
                            | "license"
                            | "product"
                            | "activation"
                            | "auth"
                            | "access"
                            | "secret"
                            | "session"
                            | "cookie"
                            | "pass"
                    );
                let strong_last = EXACT.contains(&last_word)
                    && !matches!(
                        last_word,
                        "pass"
                            | "cookie"
                            | "session"
                            | "otp"
                            | "pin"
                            | "pwd"
                            | "auth"
                            | "key"
                            | "basic"
                    );
                if !EXACT.contains(&prefix) && !strong_last && !stem_material {
                    continue;
                }
            }
            let (mut value_at, mut assignment, any_sep, mut glued_sep, mut shielded_junk) =
                separator_run(
                    &chars,
                    ends[prefix_len - 1],
                    &mut marker_cache,
                    &mut junk_cache,
                    &mut bracket_cache,
                );
            if !any_sep || value_at >= chars.len() {
                continue;
            }
            let clause_sep = chars[ends[prefix_len - 1]..value_at]
                .iter()
                .any(|ch| matches!(ch, ')' | ']' | '}' | ';' | ','));
            // A planted marker word is shield material,
            // however bracketed or encoded
            // (`bearer[[redacted]]hunter`,
            // `bearer&lsqb;redacted&rsqb;hunter`): consume
            // it and judge the value after it, never letting
            // the marker pose as the whole value while the
            // real secret tails behind it.
            let (mut value, mut value_end) = loop {
                let (value, value_end) = folded_value(&chars, value_at, leet_mode);
                if value == "redacted" || value == "redact" {
                    let (next, next_assignment, next_any, next_glued, next_junk) = separator_run(
                        &chars,
                        value_end,
                        &mut marker_cache,
                        &mut junk_cache,
                        &mut bracket_cache,
                    );
                    if next_any && next < chars.len() {
                        value_at = next;
                        assignment |= next_assignment;
                        glued_sep |= next_glued;
                        shielded_junk |= next_junk;
                        continue;
                    }
                }
                break (value, value_end);
            };
            if value.is_empty() {
                continue;
            }
            // Benign prose judgement, shared: topic, flag,
            // copula, scheme-marker, and weak-prose values
            // stay exact. An assignment separator makes a
            // topic word a value, not prose (`password=policy`
            // is the redactor's call, left untouched here);
            // a flag after a require-prefixed key stays exact
            // in every spelling.
            let mut following_at = separator_run(
                &chars,
                value_end,
                &mut marker_cache,
                &mut junk_cache,
                &mut bracket_cache,
            )
            .0;
            let (mut following, mut following_end) = folded_value(&chars, following_at, leet_mode);
            // Bare junk after a bearer/basic marker word
            // (`bearer junk hunter`, `bearer x y hunter`)
            // never shields: skip each junk segment and
            // judge the next value, identically in every
            // sink, instead of redacting only the first
            // segment in one file and the whole passphrase
            // in another. Topic/flag/copula prose stops the
            // skip (`basic credentials are stored`,
            // `bearer junk policy` redacts the junk alone),
            // unless a credential-shaped word chains after
            // the prose word (`bearer junk policy hunter`).
            while matches!(prefix, "bearer" | "basic")
                && !value.is_empty()
                && !FLAG.contains(&value.as_str())
                && !TOPIC.contains(&value.as_str())
                && !matches!(
                    value.as_str(),
                    "are" | "is" | "was" | "were" | "bearer" | "basic"
                )
                && !following.is_empty()
                && !matches!(
                    following.as_str(),
                    "are"
                        | "is"
                        | "was"
                        | "were"
                        | "host"
                        | "login"
                        | "session"
                        | "cookie"
                        | "password"
                        | "token"
                        | "secret"
                        | "bearer"
                        | "basic"
                )
                && (!FLAG.contains(&following.as_str()) && !TOPIC.contains(&following.as_str())
                    || {
                        let next_at = separator_run(
                            &chars,
                            following_end,
                            &mut marker_cache,
                            &mut junk_cache,
                            &mut bracket_cache,
                        )
                        .0;
                        let (next, _) = folded_value(&chars, next_at, leet_mode);
                        !next.is_empty()
                            && !FLAG.contains(&next.as_str())
                            && !TOPIC.contains(&next.as_str())
                            && !matches!(
                                next.as_str(),
                                "are"
                                    | "is"
                                    | "was"
                                    | "were"
                                    | "host"
                                    | "login"
                                    | "session"
                                    | "cookie"
                                    | "password"
                                    | "token"
                                    | "secret"
                                    | "bearer"
                                    | "basic"
                            )
                    })
            {
                shielded_junk = true;
                value_at = following_at;
                let (next_value, next_end) = folded_value(&chars, value_at, leet_mode);
                value = next_value;
                value_end = next_end;
                following_at = separator_run(
                    &chars,
                    value_end,
                    &mut marker_cache,
                    &mut junk_cache,
                    &mut bracket_cache,
                )
                .0;
                let (next_following, next_following_end) =
                    folded_value(&chars, following_at, leet_mode);
                following = next_following;
                following_end = next_following_end;
            }
            // Flag/topic chain: a flag or topic word closes
            // judgement only when nothing credential-shaped
            // is chained after it (`password:true=hunter`,
            // `password policy; hunter` judge the chained
            // value; `session:timeout; host: advanced` and
            // `token:count=5` stay prose).
            let mut chain_secret_at: Option<usize> = None;
            {
                let mut cur_value = value.clone();
                let mut cur_end = value_end;
                loop {
                    if !FLAG.contains(&cur_value.as_str()) && !TOPIC.contains(&cur_value.as_str()) {
                        break;
                    }
                    let (next_at, _, next_any, _, _) = separator_run(
                        &chars,
                        cur_end,
                        &mut marker_cache,
                        &mut junk_cache,
                        &mut bracket_cache,
                    );
                    if !next_any || next_at >= chars.len() {
                        break;
                    }
                    let chained_sep = chars[cur_end..next_at]
                        .iter()
                        .any(|ch| !ch.is_alphanumeric() && !dropped(*ch) && *ch != ' ');
                    if !chained_sep {
                        break;
                    }
                    let (next_value, next_end) = folded_value(&chars, next_at, leet_mode);
                    if next_value.is_empty() {
                        break;
                    }
                    if FLAG.contains(&next_value.as_str()) || TOPIC.contains(&next_value.as_str()) {
                        cur_value = next_value;
                        cur_end = next_end;
                        continue;
                    }
                    if chars[next_at..next_end]
                        .iter()
                        .all(|ch| ch.is_ascii_digit())
                        && TOPIC.contains(&cur_value.as_str())
                    {
                        break;
                    }
                    if matches!(
                        next_value.as_str(),
                        "host"
                            | "login"
                            | "session"
                            | "cookie"
                            | "password"
                            | "token"
                            | "secret"
                            | "bearer"
                            | "basic"
                            | "are"
                            | "is"
                            | "was"
                            | "were"
                    ) {
                        break;
                    }
                    chain_secret_at = Some(next_at);
                    break;
                }
            }
            // Junk consumed around a marker is never benign
            // prose, and a topic/flag/copula value after it
            // must not launder the junk (whose content may
            // itself be the secret, `bearer [hunter] policy`)
            // or shield a chained value (`bearer [junk]
            // policy hunter`): judge the chained word, or
            // force the redaction when nothing follows.
            let mut force_redact = false;
            if chain_secret_at.is_none()
                && shielded_junk
                && (FLAG.contains(&value.as_str())
                    || TOPIC.contains(&value.as_str())
                    || matches!(
                        value.as_str(),
                        "are" | "is" | "was" | "were" | "bearer" | "basic"
                    ))
            {
                if following.is_empty() {
                    force_redact = true;
                } else {
                    chain_secret_at = Some(following_at);
                }
            }
            let weak = matches!(
                prefix,
                "pass" | "cookie" | "session" | "otp" | "pin" | "pwd" | "auth" | "key" | "basic"
            );
            // Benign prose glued by clause punctuation into
            // a weak-ending compound (`login (systemd user
            // session); host: ...`) is not a credential
            // label: exact keys/markers and strong endings
            // still join however split, but a punct-split
            // weak compound before a prose value stands.
            let weak_ending = [
                "pass", "cookie", "session", "otp", "pin", "pwd", "auth", "key", "basic",
            ]
            .iter()
            .any(|ending| prefix.ends_with(ending));
            if chain_secret_at.is_none()
                && !shielded_junk
                && value.chars().all(|ch| ch.is_ascii_alphabetic())
                && !following.is_empty()
                && ((weak_ending
                    && !EXACT.contains(&prefix)
                    && punct_splits.iter().any(|at| *at < prefix_len))
                    || (weak && clause_sep))
            {
                // A weak key closed by clause punctuation
                // before a prose word (`session); host: ...`)
                // is prose, not an assignment; strong keys
                // and exact markers still judge however
                // separated, and a digit-bearing value after
                // the clause still redacts.
                continue;
            }
            // Benign prose judgement, shared: topic and flag
            // values stay exact in every separator spelling
            // (`session:timeout`, `cookie:banner`,
            // `password:true`), as do copula and weak-prose
            // values without an assignment separator. Junk
            // consumed before a planted marker is never
            // benign prose, whatever follows the marker.
            let benign = chain_secret_at.is_none()
                && !shielded_junk
                && (matches!(value.as_str(), "bearer" | "basic")
                    || FLAG.contains(&value.as_str())
                    || TOPIC.contains(&value.as_str())
                    || (!assignment
                        && (!glued_sep
                            && (matches!(value.as_str(), "are" | "is" | "was" | "were")
                                || (value.ends_with("ed") && !following.is_empty())
                                || (credential_name(&value)
                                    && matches!(
                                        following.as_str(),
                                        "are" | "is" | "was" | "were" | "have" | "has" | "been"
                                    ))
                                || (weak
                                    && value.chars().all(|ch| ch.is_ascii_alphabetic())
                                    && !following.is_empty()
                                    && !MATERIAL.contains(&value.as_str())
                                    && !credential_name(&value))))));
            if benign {
                // Canonical prose spelling through a topic
                // word, so every downstream sink agrees it
                // is prose (`bearer policy`,
                // `session:timeout`, `password*none` exact
                // everywhere), never a glued value in one
                // file and prose in another. With no marker
                // anywhere the caller returns the original
                // byte-exact.
                out.push_str("password policy ");
                i = value_at;
                handled = true;
                break;
            }
            // Canonical judged identity: the original split
            // or leet spelling (`p@assword`, `pass..word`,
            // `tok$en`) is the shield being removed, so the
            // redactor always sees the folded key/marker it
            // already judges, in every file alike.
            out.push_str(prefix);
            if force_redact {
                // Placeholder value every downstream sink
                // redacts; a planted-marker spelling is
                // prose in some sinks and would return the
                // original junk byte-exact.
                out.push_str("=x ");
                i = value_end;
            } else {
                out.push('=');
                i = chain_secret_at.unwrap_or(value_at);
            }
            handled = true;
            break;
        }
        if !handled {
            out.push(c);
            i += 1;
        }
    }
    out
}

fn redact_detail(text: &str) -> String {
    fn folded(token: &str) -> String {
        key_segments(token).concat()
    }
    fn word_end(text: &str) -> usize {
        text.find(|c: char| {
            c.is_whitespace()
                || c == JOINER_SENTINEL
                || matches!(c, '=' | ':' | ',' | ';' | ')' | ']' | '}' | '+')
        })
        .unwrap_or(text.len())
    }
    fn quoted_end(value: &str) -> Option<usize> {
        let quote = value.chars().next()?;
        if !matches!(quote, '"' | '\'') {
            return None;
        }
        let mut escaped = false;
        for (i, c) in value.char_indices().skip(1) {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == quote {
                return Some(i + c.len_utf8());
            }
        }
        Some(value.len())
    }
    fn value_end(value: &str) -> usize {
        quoted_end(value).unwrap_or_else(|| {
            value
                .find(|c: char| {
                    c.is_whitespace()
                        || c == JOINER_SENTINEL
                        || matches!(c, ',' | ';' | ')' | ']' | '}')
                })
                .unwrap_or(value.len())
        })
    }
    fn passphrase_end(value: &str, first_end: usize) -> usize {
        let mut end = first_end;
        loop {
            let tail = &value[end..];
            let gap_len = tail.len() - tail.trim_start_matches([' ', '\t', JOINER_SENTINEL]).len();
            if gap_len == 0 || end + gap_len >= value.len() {
                return end;
            }
            let next = &value[end + gap_len..];
            let next_end = value_end(next);
            let next_word = &next[..next_end];
            if next_word.is_empty()
                || matches!(folded(next_word).as_str(), "bearer" | "basic")
                || credential_name(next_word)
                || next[next_end..].starts_with(|c: char| matches!(c, '=' | ':'))
            {
                return end;
            }
            end += gap_len + next_end;
        }
    }
    fn userinfo_range(rest: &str) -> Option<(usize, usize)> {
        // Authority introducers by category, matching
        // `value_has_url_credentials`: a scheme colon with
        // any slash/backslash run (`https://`, `https:\\`,
        // `https:\`, `https:/\`), or a leading slash/
        // backslash run (`//`, `\\`, `\/`). A bare host
        // authority with no `@` is exact.
        // Slash/backslash run with joiner sentinels between
        // or around the separators included in the span.
        let slash_run = |s: &str| {
            let mut bytes = 0usize;
            let mut count = 0usize;
            for c in s.chars() {
                if matches!(c, '/' | '\\') {
                    count += 1;
                    bytes += c.len_utf8();
                } else if c == JOINER_SENTINEL {
                    bytes += c.len_utf8();
                } else {
                    break;
                }
            }
            if count == 0 {
                0
            } else {
                bytes
            }
        };
        let skip_joiners = |s: &str| {
            s.chars()
                .take_while(|c| *c == JOINER_SENTINEL)
                .map(char::len_utf8)
                .sum::<usize>()
        };
        let lead_skip = skip_joiners(rest);
        let lead_run = slash_run(&rest[lead_skip..]);
        let authority_start = if lead_run > 0 {
            lead_skip + lead_run
        } else {
            let colon = word_end(rest) + skip_joiners(&rest[word_end(rest)..]);
            if !rest[colon..].starts_with(':') || !rest[..colon].chars().any(|c| c.is_alphabetic())
            {
                return None;
            }
            let after_colon = colon + 1 + skip_joiners(&rest[colon + 1..]);
            let run = slash_run(&rest[after_colon..]);
            if run == 0 {
                return None;
            }
            after_colon + run
        };
        let after = &rest[authority_start..];
        // Authority ends only at plain whitespace, slash
        // or backslash, `?`, `#`, or a quote/angle prose
        // delimiter; joiner material (invisible/format/
        // control, tab/LF/CR class, literal or encoded)
        // inside the authority never terminates it.
        // Comma, semicolon, closing
        // paren/bracket/brace, and apostrophe are valid
        // inside userinfo and never terminate it, so a
        // literal marker's closing bracket cannot shield
        // the fragment after it.
        let authority_end = after
            .find(|c: char| {
                (c.is_whitespace() && !is_joiner_char(c) && c != JOINER_SENTINEL)
                    || matches!(c, '/' | '\\' | '?' | '#' | '"' | '<' | '>')
            })
            .unwrap_or(after.len());
        let at = after[..authority_end].rfind('@')?;
        if at == 0 {
            return None;
        }
        Some((authority_start, authority_start + at))
    }
    /// Glued-separator assignment (`password@hunter`,
    /// `password#hunter`, `password|hunter`,
    /// `password~hunter`, `password\hunter`,
    /// `password$hunter`, `password!hunter`; `&`/`%`/`+`
    /// judge in the assignment path): the separator
    /// is an assignment joiner when the left side judges
    /// credential material, exactly like `=`. Leet keys
    /// (`p@ssword=hunter`) never split at the leet symbol:
    /// their left side (`p`) does not judge, and the whole
    /// token falls through to the assignment judgement.
    /// Benign bearers (`passage@west`, `keyboard#layout`)
    /// and topic twins (`session@timeout`, `cookie@banner`)
    /// stay exact. Returns (value start, value end).
    fn glued_range(rest: &str) -> Option<(usize, usize)> {
        fn left_judges(left: &str) -> bool {
            if credential_name(left) {
                return true;
            }
            if !is_sensitive_key(left) {
                return false;
            }
            // Require-prefixed policy flags stay exact even
            // though config judgement restricts them
            // (`require-password@true`).
            let segs = key_segments(left);
            let n = segs.len();
            let require_at = |i: usize| {
                segs.get(i)
                    .is_some_and(|s| matches!(s.as_str(), "require" | "requires" | "required"))
            };
            if n >= 2 && require_at(n - 2) && credential_segment_core(&segs[n - 1]) {
                return false;
            }
            if n >= 3
                && require_at(n - 3)
                && credential_segment_core(&segs[n - 2])
                && TOPIC_SEGMENTS.contains(&segs[n - 1].as_str())
            {
                return false;
            }
            true
        }
        let token_end = rest
            .find(|c: char| {
                c.is_whitespace()
                    || c == JOINER_SENTINEL
                    || matches!(c, ',' | ';' | ')' | ']' | '}')
            })
            .unwrap_or(rest.len());
        let mut sep_count = 0usize;
        let mut prev_sep_end = 0usize;
        let mut prev_component = "";
        for (i, c) in rest[..token_end].char_indices() {
            if !matches!(c, '@' | '#' | '|' | '~' | '\\' | '$' | '!' | '*') {
                continue;
            }
            sep_count += 1;
            let component = &rest[prev_sep_end..i];
            // Whole-left judgement for the first few
            // separators (compound keys), then the trailing
            // component/pair only, so a separator flood
            // stays linear instead of rejudging every prefix.
            let judges = if sep_count <= 8 {
                i > 0 && left_judges(&rest[..i])
            } else {
                left_judges(component)
                    || (!prev_component.is_empty()
                        && prev_component.len() + component.len() <= MAX_KEY_BYTES
                        && left_judges(&format!("{prev_component}.{component}")))
            };
            prev_component = component;
            prev_sep_end = i + c.len_utf8();
            if !judges {
                continue;
            }
            // Leet key (`pa$$word=hunter`, `p@ssword=hunter`):
            // the @/$ is a letter of the key, not a glued
            // separator, when the whole pre-assignment token
            // judges as the key itself.
            if matches!(c, '@' | '$') {
                let token = &rest[..token_end];
                if let Some(eq) = token.find(['=', ':']) {
                    if eq > i && credential_name(&token[..eq]) {
                        continue;
                    }
                }
            }
            let after_sep = &rest[i + c.len_utf8()..];
            let gap = after_sep.len()
                - after_sep
                    .trim_start_matches([' ', '\t', JOINER_SENTINEL])
                    .len();
            let value = &after_sep[gap..];
            if value.is_empty() {
                continue;
            }
            let v_end = value_end(value);
            if quoted_end(value).is_none()
                && (TOPIC_SEGMENTS.contains(&folded(&value[..v_end]).as_str())
                    || matches!(
                        folded(&value[..v_end]).as_str(),
                        "true"
                            | "false"
                            | "yes"
                            | "no"
                            | "on"
                            | "off"
                            | "enabled"
                            | "disabled"
                            | "required"
                            | "optional"
                            | "none"
                            | "null"
                            | "unset"
                            | "never"
                            | "always"
                    ))
            {
                // Topic and flag values keep their prose
                // judgement in glued spelling too
                // (`password*true` exact, like plans/probes).
                continue;
            }
            let extent = if quoted_end(value).is_none() {
                passphrase_end(value, v_end)
            } else {
                v_end
            };
            let value_start = i + c.len_utf8() + gap;
            return Some((value_start, value_start + extent));
        }
        None
    }

    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        // A joiner run copies whole: per-char handling
        // rescans the run in `userinfo_range` and a pure
        // joiner flood goes quadratic.
        if rest.starts_with(JOINER_SENTINEL) {
            let run = rest
                .chars()
                .take_while(|c| *c == JOINER_SENTINEL)
                .map(char::len_utf8)
                .sum::<usize>();
            out.push_str(&rest[..run]);
            rest = &rest[run..];
            continue;
        }
        if let Some((start, end)) = userinfo_range(rest) {
            out.push_str(&rest[..start]);
            out.push_str("[redacted]");
            rest = &rest[end..];
            continue;
        }
        if let Some((start, end)) = glued_range(rest) {
            out.push_str(&rest[..start]);
            out.push_str("[redacted]");
            rest = &rest[end..];
            continue;
        }
        let first_end = word_end(rest);
        let first = &rest[..first_end];
        let mut key_end = first_end;
        let mut is_key = credential_name(first);
        let marker = matches!(folded(first).as_str(), "bearer" | "basic");
        if !marker {
            // Split-word keys (`pass word`, `api key`,
            // `private key`, `auth key`) judge joined; a
            // following credential word is judged on its own,
            // never swallowed, unless it is the material word
            // completing the compound.
            let mut joined = folded(first);
            let mut cursor = first_end;
            for _ in 0..2 {
                let gap = &rest[cursor..];
                let gap_len = gap.len()
                    - gap
                        .trim_start_matches(|c: char| c.is_whitespace() || c == JOINER_SENTINEL)
                        .len();
                if gap_len == 0 || cursor + gap_len >= rest.len() {
                    break;
                }
                let next = &rest[cursor + gap_len..];
                // Only the segment before a glued separator
                // can complete the split key; the rest is its
                // glued value (`bea<ZWSP>rer~hunter`).
                let next_end = word_end(next).min(
                    next.find(|c: char| {
                        matches!(
                            c,
                            '@' | '#' | '|' | '~' | '\\' | '$' | '!' | '&' | '%' | '+' | '*'
                        )
                    })
                    .unwrap_or(usize::MAX),
                );
                let next_folded = folded(&next[..next_end]);
                let candidate = format!("{joined}{next_folded}");
                if next_end == 0
                    || (credential_name(&next[..next_end])
                        && !(MATERIAL_SEGMENTS.contains(&next_folded.as_str())
                            && credential_segment_core(&candidate)))
                {
                    break;
                }
                joined.push_str(&next_folded);
                cursor += gap_len + next_end;
                let stem_join = matches!(next_folded.as_str(), "key" | "code" | "phrase")
                    && matches!(
                        folded(first).as_str(),
                        "api"
                            | "private"
                            | "public"
                            | "verification"
                            | "seed"
                            | "reset"
                            | "backup"
                            | "master"
                            | "ssh"
                            | "gpg"
                            | "encryption"
                            | "signing"
                            | "recovery"
                            | "security"
                            | "login"
                            | "confirmation"
                            | "factor"
                            | "host"
                            | "device"
                            | "license"
                            | "product"
                            | "activation"
                    );
                if credential_segment_core(&joined)
                    && (!is_key || CREDENTIAL_NEEDLES.contains(&joined.as_str()))
                    && (CREDENTIAL_NEEDLES.contains(&joined.as_str())
                        || credential_name(first)
                        || stem_join)
                {
                    key_end = cursor;
                    is_key = true;
                    break;
                }
                if joined.len() > 32 {
                    break;
                }
            }
        }
        if (is_key || marker) && key_end < rest.len() {
            let after_key = &rest[key_end..];
            // Assignment, whitespace, or a glued separator
            // run after a (possibly split) key/marker judges
            // as the value joiner.
            let sep_len = after_key.len()
                - after_key
                    .trim_start_matches(|c: char| {
                        c.is_whitespace()
                            || c == JOINER_SENTINEL
                            || matches!(
                                c,
                                '=' | ':'
                                    | '+'
                                    | '@'
                                    | '#'
                                    | '|'
                                    | '~'
                                    | '\\'
                                    | '$'
                                    | '!'
                                    | '&'
                                    | '%'
                                    | '*'
                            )
                    })
                    .len();
            let has_assignment_sep = after_key[..sep_len].chars().any(|c| matches!(c, '=' | ':'));
            let value = &after_key[sep_len..];
            if sep_len > 0 && !value.is_empty() {
                let v_end = value_end(value);
                let v_word = &value[..v_end];
                let after_value = value[v_end..]
                    .trim_start_matches(|c: char| c.is_whitespace() || c == JOINER_SENTINEL);
                let scheme_marker = is_key
                    && matches!(folded(v_word).as_str(), "bearer" | "basic")
                    && quoted_end(value).is_none();
                let after_word_end = word_end(after_value);
                let first_folded = folded(first);
                // Hoisted once: segment forms of a flood token
                // are computed a single time, not per weak stem.
                let first_forms = if is_key && key_end == first_end {
                    segment_forms(&first_folded)
                } else {
                    Vec::new()
                };
                let weak_context = is_key
                    && key_end == first_end
                    && (form_in(&first_forms, WEAK_STEMS)
                        || (first_folded.ends_with('s') && credential_segment_core(&first_folded)));
                // Whitespace-joined prose guard: a credential
                // word followed by a topic/status phrase is
                // prose, not a value (`password policy
                // updated`, `session timeout`, `cookie banner
                // shown`, `basic settings`). Assignment
                // separators and quoted values always redact.
                let prose = scheme_marker
                    || (!has_assignment_sep
                        && folded(first) != "bearer"
                        && quoted_end(value).is_none()
                        && v_word.chars().all(|c| c.is_alphabetic())
                        && !after_value.starts_with(|c: char| matches!(c, ',' | ';'))
                        && (TOPIC_SEGMENTS.contains(&folded(v_word).as_str())
                            || matches!(
                                folded(v_word).as_str(),
                                "true"
                                    | "false"
                                    | "yes"
                                    | "no"
                                    | "on"
                                    | "off"
                                    | "enabled"
                                    | "disabled"
                                    | "required"
                                    | "optional"
                                    | "none"
                                    | "null"
                                    | "unset"
                                    | "never"
                                    | "always"
                            )
                            || (!after_value.is_empty()
                                && (folded(v_word).ends_with("ed")
                                    || after_value
                                        .starts_with(|c: char| matches!(c, '=' | ':'))
                                    || (credential_name(v_word)
                                        && matches!(
                                            folded(&after_value[..after_word_end]).as_str(),
                                            "are" | "is" | "was" | "were" | "have" | "has" | "been"
                                        ))
                                    || (matches!(
                                        folded(v_word).as_str(),
                                        "are" | "is" | "was" | "were" | "have" | "has" | "been"
                                    ) && folded(&after_value[..after_word_end])
                                        .ends_with("ed"))
                                    || (weak_context
                                        && !MATERIAL_SEGMENTS
                                            .contains(&folded(v_word).as_str())
                                        && !credential_name(v_word))))));
                if scheme_marker {
                    // Leave the bearer/basic marker for its own
                    // judgement over the following value.
                    out.push_str(&rest[..key_end + sep_len]);
                    rest = value;
                    continue;
                }
                if prose && credential_name(v_word) {
                    out.push_str(&rest[..key_end + sep_len + v_end]);
                    rest = &value[v_end..];
                    continue;
                }
                if !prose {
                    let extent = if is_key && quoted_end(value).is_none() {
                        passphrase_end(value, v_end)
                    } else {
                        v_end
                    };
                    out.push_str(&rest[..key_end + sep_len]);
                    out.push_str("[redacted]");
                    rest = &value[extent..];
                    continue;
                }
            }
        }
        let advance = if first_end == 0 {
            rest.chars().next().map(char::len_utf8).unwrap_or(0)
        } else {
            first_end
                + rest[first_end..]
                    .chars()
                    .next()
                    .map(char::len_utf8)
                    .unwrap_or(0)
        };
        out.push_str(&rest[..advance]);
        rest = &rest[advance..];
    }
    out
}

/// Redact one bounded window of detail: control/invisible
/// joiner material becomes the joiner sentinel before
/// judgement (a key/value separator, never an authority
/// terminator, so filler-joined credential shapes judge
/// like their spaced twins and a joiner inside userinfo
/// shields nothing), encoded joiners decode, credential material
/// redacts, and only a bounded window is ever read or
/// copied. Returns the redacted window and whether more
/// input exists past it. An authority still unterminated at
/// the window end with more input past it fails closed: it
/// may be userinfo whose closing `@` sits past the window,
/// whether or not an earlier `@` is already visible
/// (`https://<2000-char token>@host`,
/// `https://u@<long secret>@host`), so no fragment of it
/// renders. Benign in-cap detail is exact.
fn redact_window(text: &str, max_chars: usize) -> (String, bool) {
    // Joiner padding never counts toward the window, so a
    // flood of invisible material cannot push a credential
    // shape past the judged prefix; total scan is bounded.
    let window_cap = max_chars.saturating_mul(4).saturating_add(64);
    let mut window = String::new();
    let mut counted = 0usize;
    let mut truncated = false;
    let mut iter = text.chars();
    for c in iter.by_ref().take(window_cap.saturating_add(8192)) {
        if counted > window_cap {
            truncated = true;
            break;
        }
        if !is_joiner_char(c) {
            counted += 1;
        }
        window.push(if is_joiner_char(c) {
            JOINER_SENTINEL
        } else {
            c
        });
    }
    if !truncated {
        // More input past the bounded scan, judged without
        // scanning the whole flood to count it.
        truncated = iter.next().is_some();
    }
    let decoded = decode_encoded_joiners(&window, false);
    // Malformed escapes left in credential position fail
    // closed as assignment separators; elsewhere they stay
    // exact (`100% sure`).
    let mut judged = String::with_capacity(decoded.len());
    let mut rest = decoded.as_str();
    while !rest.is_empty() {
        let Some(pos) = rest.find(['%', '&']) else {
            judged.push_str(rest);
            break;
        };
        let before = &rest[..pos];
        // Folded key/marker before the escape, however
        // spelled: joiner-split, leet, accented, or already
        // followed by a separator run from a chained escape.
        let trimmed = before.trim_end_matches(|c: char| {
            c == JOINER_SENTINEL
                || is_joiner_char(c)
                || matches!(
                    c,
                    '~' | '*'
                        | '('
                        | ')'
                        | '['
                        | ']'
                        | '{'
                        | '}'
                        | ','
                        | ';'
                        | ':'
                        | '='
                        | '+'
                        | '#'
                        | '|'
                        | '\\'
                        | '&'
                        | '%'
                        | '\''
                        | '"'
                        | '<'
                        | '>'
                        | '?'
                        | '/'
                        | '^'
                        | '`'
                )
        });
        let word_start = trimmed
            .char_indices()
            .rev()
            .find(|(_, c)| {
                !(c.is_alphanumeric()
                    || matches!(c, '-' | '_' | '.' | '@' | '$' | '!')
                    || *c == JOINER_SENTINEL
                    || is_joiner_char(*c))
            })
            .map(|(p, c)| p + c.len_utf8())
            .unwrap_or(0);
        let word_owned: String = trimmed[word_start..]
            .chars()
            .filter(|c| *c != JOINER_SENTINEL && !is_joiner_char(*c))
            .collect();
        let word = word_owned.as_str();
        judged.push_str(before);
        if !word.is_empty()
            && (credential_name(word)
                || matches!(key_segments(word).concat().as_str(), "bearer" | "basic"))
        {
            judged.push('~');
            let tail = &rest[pos..];
            // A chained encoding is eaten whole, however
            // deep: each level that decodes to an
            // introducer (`&amp;`, `&#38;`, `%26`,
            // `&percnt;`) introduces the next level's body
            // directly, so no leftover entity body can
            // pose as the value (`password&amp;ast;hunter`
            // and any deeper spelling judge like the glued
            // twin). A malformed first level falls back to
            // eating its short scaffold/body only; eating
            // the whole following word would hide the value.
            fn entity_body(tail: &str) -> Option<(usize, char)> {
                let (body, radix) = if let Some(hex) =
                    tail.strip_prefix("#x").or_else(|| tail.strip_prefix("#X"))
                {
                    (hex, 16)
                } else if let Some(dec) = tail.strip_prefix('#') {
                    (dec, 10)
                } else {
                    (tail, 0)
                };
                let name_len = body
                    .chars()
                    .take(16)
                    .take_while(|c| c.is_ascii_alphanumeric())
                    .map(char::len_utf8)
                    .sum::<usize>();
                if name_len == 0 || !body[name_len..].starts_with(';') {
                    return None;
                }
                let name = &body[..name_len];
                let decoded = if radix == 0 {
                    match name.to_ascii_lowercase().as_str() {
                        "amp" => '&',
                        "percnt" => '%',
                        "bsol" => '\\',
                        _ => '*',
                    }
                } else {
                    u32::from_str_radix(name, radix)
                        .ok()
                        .and_then(char::from_u32)
                        .unwrap_or('*')
                };
                Some((tail.len() - body.len() + name_len + 1, decoded))
            }
            fn percent_body(tail: &str) -> Option<(usize, char)> {
                let hex = tail.get(..2)?;
                if !hex.chars().all(|c| c.is_ascii_hexdigit()) {
                    return None;
                }
                let byte = u8::from_str_radix(hex, 16).ok()?;
                Some((2, byte as char))
            }
            fn escape_body(tail: &str) -> Option<(usize, char)> {
                let (digits, width) = if let Some(hex) = tail.strip_prefix('u') {
                    (hex.get(..4)?, 5)
                } else if let Some(hex) = tail.strip_prefix('x') {
                    (hex.get(..2)?, 3)
                } else {
                    return None;
                };
                if !digits.chars().all(|c| c.is_ascii_hexdigit()) {
                    return None;
                }
                let decoded = u32::from_str_radix(digits, 16)
                    .ok()
                    .and_then(char::from_u32)
                    .unwrap_or('*');
                Some((width, decoded))
            }
            let mut skip = 0usize;
            let mut introducer = true;
            let mut kind = '&';
            loop {
                let rest_tail = &tail[skip..];
                let parsed = if introducer {
                    if let Some(body) = rest_tail.strip_prefix('&') {
                        entity_body(body).map(|(len, c)| (len + 1, c))
                    } else if let Some(body) = rest_tail.strip_prefix('%') {
                        percent_body(body).map(|(len, c)| (len + 1, c))
                    } else {
                        None
                    }
                } else {
                    match kind {
                        '&' => entity_body(rest_tail),
                        '%' => percent_body(rest_tail),
                        '\\' => escape_body(rest_tail),
                        _ => None,
                    }
                };
                match parsed {
                    Some((len, decoded)) => {
                        skip += len;
                        kind = decoded;
                        introducer = false;
                        if !matches!(kind, '&' | '%' | '\\') {
                            break;
                        }
                    }
                    None => break,
                }
            }
            if skip == 0 {
                let scaffold = if tail.starts_with("&#x") || tail.starts_with("&#X") {
                    3
                } else if tail.starts_with("&#") {
                    2
                } else {
                    1
                };
                let named_entity = scaffold == 1 && tail.starts_with('&') && {
                    let name_len = tail[1..]
                        .chars()
                        .take(16)
                        .take_while(|c| c.is_ascii_alphanumeric())
                        .map(char::len_utf8)
                        .sum::<usize>();
                    name_len > 0 && tail[1 + name_len..].starts_with(';')
                };
                let body_cap = if named_entity {
                    16
                } else if scaffold == 1 {
                    2
                } else {
                    6
                };
                let body_len = tail[scaffold..]
                    .chars()
                    .take(body_cap)
                    .take_while(|c| c.is_ascii_alphanumeric())
                    .map(char::len_utf8)
                    .sum::<usize>();
                skip = scaffold + body_len;
                if tail[skip..].starts_with(';') {
                    skip += 1;
                }
            }
            rest = &tail[skip..];
        } else {
            let c = rest[pos..].chars().next().unwrap_or('%');
            judged.push(c);
            rest = &rest[pos + c.len_utf8()..];
        }
    }
    let mut judged = generative_credential_shield(&judged);
    if truncated {
        // Fail closed on an unterminated authority at the
        // window end (see above): scan the judged window,
        // before redaction, for an authority introducer
        // whose authority runs to the end of the window
        // with no terminator. A visible `@` does not
        // terminate it: the fragment after it is still
        // userinfo when the closing at-sign sits past the
        // window, so the whole authority redacts. Scanning
        // before `redact_detail` also keeps an inserted
        // marker's closing bracket from posing as the
        // authority terminator.
        let bytes = judged.as_bytes();
        // Joiner sentinel byte sequence: skipped between a
        // scheme colon and its slash run, and inside the
        // run, exactly as in `userinfo_range`.
        let sentinel_at = |at: usize| bytes[at..].starts_with(&[0xf3, 0xb0, 0x80, 0x89]);
        let skip_sentinels = |mut at: usize| {
            while sentinel_at(at) {
                at += 4;
            }
            at
        };
        let slash_run_end = |mut at: usize| {
            let mut count = 0usize;
            loop {
                at = skip_sentinels(at);
                if matches!(bytes.get(at), Some(b'/' | b'\\')) {
                    count += 1;
                    at += 1;
                } else {
                    break;
                }
            }
            (count, skip_sentinels(at))
        };
        let mut i = 0;
        while i < bytes.len() {
            let authority_start = if bytes[i] == b':'
                && i > 0
                && (bytes[i - 1].is_ascii_alphabetic() || bytes[i - 1] >= 0x80)
            {
                let (count, end) = slash_run_end(i + 1);
                (count >= 1).then_some(end)
            } else if matches!(bytes[i], b'/' | b'\\')
                && (i == 0
                    || (i >= 4 && sentinel_at(i - 4))
                    || matches!(
                        bytes[i - 1],
                        b' ' | b'\t'
                            | b'\n'
                            | b'\r'
                            | b'"'
                            | b'\''
                            | b'('
                            | b'['
                            | b'{'
                            | b'='
                            | b'<'
                    ))
            {
                let (count, end) = slash_run_end(i);
                (count >= 1).then_some(end)
            } else {
                None
            };
            if let Some(start) = authority_start {
                // A literal marker at the authority head is
                // not a terminator either: its closing
                // bracket must not shield the fragment after
                // a visible at-sign.
                let authority = judged[start..]
                    .strip_prefix("[redacted]")
                    .unwrap_or(&judged[start..]);
                // Same terminator category as
                // `userinfo_range`: comma, semicolon,
                // closing paren/bracket/brace, and
                // apostrophe inside the authority do not
                // terminate it.
                let unterminated = !authority.is_empty()
                    && !authority.chars().any(|c| {
                        c.is_whitespace() || matches!(c, '/' | '\\' | '?' | '#' | '"' | '<' | '>')
                    });
                if unterminated {
                    judged.truncate(start);
                    judged.push_str("[redacted]");
                    break;
                }
                i = start;
            } else {
                i += 1;
            }
        }
    }
    let redacted: String = redact_detail(&judged)
        .chars()
        .map(|c| if c == JOINER_SENTINEL { '\u{200b}' } else { c })
        .collect();
    if !truncated && !redacted.contains("[redacted]") {
        // Nothing credential-shaped: original spelling,
        // encoding, and unicode stay byte-exact in every
        // sink, however the judgement copy was canonicalized.
        (text.to_string(), truncated)
    } else {
        (redacted, truncated)
    }
}

/// Overflow hash over redacted material only, never the raw
/// tail: within the credential-shape budget the whole text
/// redacts before hashing (distinct benign floods stay
/// distinct, distinct secrets collide by design); past it,
/// the redacted head window plus the redacted tail window
/// with its first token fragment dropped (a continuation
/// fragment may be a secret value whose key sits before the
/// tail window).
fn redacted_overflow_hash(text: &str, max_chars: usize) -> u64 {
    if text.len() <= 16 * 1024 {
        let (redacted, _) = redact_window(text, 4096);
        return tail_hash(&redacted);
    }
    let (head, _) = redact_window(text, max_chars);
    let tail_start = text
        .char_indices()
        .rev()
        .nth(1023)
        .map(|(i, _)| i)
        .unwrap_or(0);
    let tail = &text[tail_start..];
    let tail_fragment = match tail.find(|c: char| {
        c.is_whitespace() || matches!(c, ',' | ';' | ')' | ']' | '}' | '/' | '\\' | '?' | '#')
    }) {
        Some(i) => &tail[i..],
        None => "",
    };
    let (tail_redacted, _) = redact_window(tail_fragment, 256);
    tail_hash(&format!("{head}\u{1}{tail_redacted}"))
}

/// Bounded audit/detail rendering over [`redact_window`]:
/// at most `max_chars` redacted chars, with true byte length
/// and a redacted-material hash on overflow.
fn bounded_detail(text: &str, max_chars: usize) -> String {
    bounded_detail_marked(text, max_chars).0
}

/// [`bounded_detail`] plus whether the redacted window
/// carried a marker, judged before render truncation.
fn bounded_detail_marked(text: &str, max_chars: usize) -> (String, bool) {
    let (redacted, truncated) = redact_window(text, max_chars);
    let marked = redacted.contains("[redacted]");
    // Joiner padding (rendered as zero-width material by
    // the window) never counts toward the render cap.
    let mut out: String = redacted
        .chars()
        .filter(|c| !is_invisible_char(*c))
        .take(max_chars)
        .collect();
    if truncated || redacted.chars().count() > max_chars {
        out.push_str(&format!(
            "...({} bytes, {:016x})",
            text.len(),
            redacted_overflow_hash(text, max_chars)
        ));
    }
    (out, marked)
}

/// True when a string value carries credential-shaped
/// material anywhere: URL userinfo, a credential assignment,
/// or a bearer/basic marker value. Benign twins
/// (`passage=west`, `session timeout`, `cookie banner`,
/// `require-password=true`) are not credential-shaped.
fn value_has_credential_shape(value: &str) -> bool {
    if value.len() > 16 * 1024 {
        return true;
    }
    // Judge the whole redacted window, not the truncated
    // render: a marker past the render cap still counts.
    value_has_url_credentials(value) || redact_window(value, 4096).0.contains("[redacted]")
}

/// Recursive credential judgement for typed config values,
/// iterative with an aggregate node/depth budget: a table
/// key that is credential material, or any string leaf with
/// credential shape, taints the whole value. Over budget
/// fails closed; a forged deep/wide value never recurses.
fn config_value_has_credentials(value: &ConfigValue) -> bool {
    let mut stack: Vec<(&ConfigValue, usize)> = vec![(value, 0)];
    let mut nodes = 0usize;
    while let Some((value, depth)) = stack.pop() {
        nodes += 1;
        if nodes > 4096 || depth > 16 {
            return true;
        }
        match value {
            ConfigValue::String(v) => {
                if value_has_credential_shape(v) {
                    return true;
                }
            }
            ConfigValue::Array(items) => {
                // Budget-check before extending: a forged wide
                // vec never materializes an unbounded stack.
                if nodes + stack.len() + items.len() > 4096 {
                    return true;
                }
                stack.extend(items.iter().map(|item| (item, depth + 1)));
            }
            ConfigValue::Table(table) => {
                for (key, inner) in table {
                    if credential_name(key) || is_sensitive_key(key) {
                        return true;
                    }
                    if nodes + stack.len() + 1 > 4096 {
                        return true;
                    }
                    stack.push((inner, depth + 1));
                }
            }
            _ => {}
        }
    }
    false
}

/// Recursive form for typed config values: an array or table
/// holding a credentialed URL (or any credential-shaped
/// string / credential table key) is just as sensitive as
/// the bare string.
pub fn config_value_has_url_credentials(value: &ConfigValue) -> bool {
    config_value_has_credentials(value)
}

/// Executor argv judgement, before anything runs: a
/// credential-shaped argument, a credential key/marker
/// argument consuming the next element, or an over-budget
/// argv refuses the whole argv; the executor sees nothing.
/// Benign flags (`--keyboard`, `--author`) judge clean.
fn argv_has_credentials(argv: &[String]) -> bool {
    if argv.len() > 64 {
        return true;
    }
    let mut consume_next = false;
    for arg in argv {
        if arg.len() > MAX_IDENTITY_BYTES {
            return true;
        }
        if consume_next {
            return true;
        }
        if value_has_credential_shape(arg) {
            return true;
        }
        let bare = arg.trim_start_matches('-');
        if credential_name(bare)
            || matches!(key_segments(bare).concat().as_str(), "bearer" | "basic")
        {
            consume_next = true;
        }
    }
    false
}

pub const REDACTED: &str = "<redacted>";

// ---------------------------------------------------------- export/import

pub const EXPORT_HEADER: &str = "# Crabby Settings export v1";
pub const MAX_IMPORT_BYTES: usize = 512 * 1024;
pub const MAX_IMPORT_KEYS: usize = 4096;
pub const MAX_VALUE_CHARS: usize = 4096;

/// Whether one exported value must be tightened to
/// `<redacted>`: sensitive/posture key, credential-shaped
/// material anywhere inside the value, invisible/control
/// material that would spoof the exported document (tab
/// aside, which the serializer escapes), a non-finite float
/// that would not reparse, or a value past the import caps
/// (so the export always reparses). Iterative and budgeted;
/// over budget tightens rather than claiming clean.
fn export_value_must_redact(key: &str, value: &ConfigValue) -> bool {
    if is_sensitive_key(key) || config_value_has_credentials(value) {
        return true;
    }
    let mut stack: Vec<(&ConfigValue, usize)> = vec![(value, 0)];
    let mut nodes = 0usize;
    while let Some((value, depth)) = stack.pop() {
        nodes += 1;
        if nodes > 4096 || depth > 16 {
            return true;
        }
        match value {
            ConfigValue::String(s) => {
                if s.chars().take(MAX_VALUE_CHARS + 1).count() > MAX_VALUE_CHARS
                    || s.chars()
                        .any(|c| is_invisible_char(c) || (c.is_control() && c != '\t'))
                {
                    return true;
                }
            }
            ConfigValue::Float(f) if !f.is_finite() => return true,
            ConfigValue::Array(items) => {
                if items.len() > 1024 || nodes + stack.len() + items.len() > 4096 {
                    return true;
                }
                stack.extend(items.iter().map(|item| (item, depth + 1)));
            }
            ConfigValue::Table(table) => {
                if table.len() > 1024 {
                    return true;
                }
                for (inner_key, inner) in table {
                    if inner_key.len() > MAX_KEY_BYTES
                        || !has_visible_alphanumeric(inner_key)
                        || has_forbidden_text_char(inner_key)
                        || nodes + stack.len() + 1 > 4096
                    {
                        return true;
                    }
                    stack.push((inner, depth + 1));
                }
            }
            _ => {}
        }
    }
    false
}

/// Serialize the settings document for export: header, then the
/// config with every sensitive value replaced by `<redacted>`
/// (the key stays so the shape is visible; the value never
/// leaves). Bounded and injection-proof: at most
/// `MAX_IMPORT_KEYS` entries and an import-sized document,
/// folded-duplicate identities all tightened (never one
/// spelling winning over its twin), excess entries omitted
/// with an honest count note, and benign in-cap documents
/// byte-exact as before. The result always reparses through
/// the import validation.
pub fn export_text(cfg: &Config) -> String {
    let flat = cfg.flatten();
    // Folded-duplicate groups: every spelling in the group
    // tightens, in either order.
    let mut folded_counts: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    for (key, _) in flat.iter().take(MAX_IMPORT_KEYS * 2) {
        if let Some(folded) = folded_key_identity(key) {
            *folded_counts.entry(folded).or_insert(0) += 1;
        }
    }
    let mut clean = Config::new();
    let mut approx_bytes = EXPORT_HEADER.len() + 64;
    let mut omitted = 0usize;
    for (index, (key, value)) in flat.into_iter().enumerate() {
        // A key identity the import validation would refuse
        // (non-ASCII/confusable spelling, punctuation-only or
        // overlong segment) is omitted with the honest count,
        // so the export always reparses; its value never
        // leaves either way.
        // Aligned with import key validation exactly: a
        // backslash key segment import refuses is omitted
        // here too, never exported un-reparseable.
        let key_reparses = key.len() <= MAX_KEY_BYTES
            && key.split('.').all(|seg| {
                seg.chars().any(|c| c.is_ascii_alphanumeric())
                    && seg
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
            });
        if index >= MAX_IMPORT_KEYS || approx_bytes > MAX_IMPORT_BYTES / 2 || !key_reparses {
            omitted += 1;
            continue;
        }
        let duplicate = folded_key_identity(&key)
            .is_some_and(|folded| folded_counts.get(&folded).copied().unwrap_or(0) > 1);
        let redact = duplicate || export_value_must_redact(&key, &value);
        // Approximate serialized size before writing, so a
        // flood document stays import-sized; the serializer
        // escapes strings, so this never undercounts by more
        // than the escape factor the half-budget absorbs.
        approx_bytes += key.len() + 16;
        if redact {
            approx_bytes += REDACTED.len();
            clean.set(&key, ConfigValue::String(REDACTED.into()));
        } else {
            // Iterative serialized-size estimate with its own
            // budget; over budget counts as the whole budget.
            let mut stack: Vec<&ConfigValue> = vec![&value];
            let mut nodes = 0usize;
            'size: while let Some(item) = stack.pop() {
                nodes += 1;
                if nodes > 4096 {
                    approx_bytes = MAX_IMPORT_BYTES;
                    break;
                }
                match item {
                    ConfigValue::String(s) => approx_bytes += s.len() * 2 + 2,
                    ConfigValue::Array(items) => {
                        // Budget-check before extending, as in
                        // the credential traversals above.
                        if nodes + stack.len() + items.len() > 4096 {
                            approx_bytes = MAX_IMPORT_BYTES;
                            break 'size;
                        }
                        stack.extend(items.iter());
                    }
                    ConfigValue::Table(table) => {
                        for (inner_key, inner) in table {
                            if nodes + stack.len() + 1 > 4096 {
                                approx_bytes = MAX_IMPORT_BYTES;
                                break 'size;
                            }
                            approx_bytes += inner_key.len() + 4;
                            stack.push(inner);
                        }
                    }
                    _ => approx_bytes += 32,
                }
            }
            clean.set(&key, value);
        }
    }
    let mut out = format!(
        "{EXPORT_HEADER}\n# Sensitive values are redacted and refused on import.\n{}",
        clean.serialize()
    );
    if omitted > 0 {
        out.push_str(&format!(
            "# {omitted} entr{} omitted over the export budget.\n",
            if omitted == 1 { "y" } else { "ies" }
        ));
    }
    out
}

#[derive(Clone, PartialEq, Eq)]
pub struct ImportPreview {
    /// Keys whose value would change (or be added), sorted.
    pub changed: Vec<String>,
    /// Keys present but identical to the current document.
    pub unchanged: usize,
    /// Sensitive keys refused outright.
    pub refused: Vec<String>,
}

impl std::fmt::Debug for ImportPreview {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportPreview")
            .field(
                "changed",
                &bounded_debug_items(&self.changed, |k| bounded_render(k, 64)),
            )
            .field("unchanged", &self.unchanged)
            .field(
                "refused",
                &bounded_debug_items(&self.refused, |k| bounded_render(k, 64)),
            )
            .finish()
    }
}

/// Semantic check for keys the core `Settings` struct owns. The
/// structural validation above proves the file parses and is
/// bounded; without this, an import could store
/// `personalization.theme = "evil"`, `display.brightness_pct =
/// 99999`, or a path-shaped default-app id, and every later reader
/// would silently reinterpret it. Unknown keys (ext.*, explorer
/// appearance/behavior) pass: their owners validate them, and
/// sensitive-shaped ones are refused separately. Known keys must
/// carry the exact type and a value `Settings::from_config` would
/// accept without clamping or falling back.
fn validate_known_core_key(key: &str, value: &ConfigValue) -> Result<(), String> {
    use settings as s;
    let bad = |want: &str| {
        Err(format!(
            "invalid value for {key:?}: expected {want}",
            key = bounded_echo(key)
        ))
    };
    let as_bool = matches!(value, ConfigValue::Bool(_));
    let int_in = |allowed: &[u16]| match value {
        ConfigValue::Integer(v) => {
            *v >= 0 && *v <= u16::MAX as i64 && allowed.contains(&(*v as u16))
        }
        _ => false,
    };
    let int_range = |lo: i64, hi: i64, step: i64| match value {
        ConfigValue::Integer(v) => *v >= lo && *v <= hi && (v - lo) % step == 0,
        _ => false,
    };
    let str_in = |allowed: &[&str]| match value {
        ConfigValue::String(v) => allowed.contains(&v.as_str()),
        _ => false,
    };
    let pair_in = |allowed: &[(&str, &str)]| match value {
        ConfigValue::String(v) => allowed.iter().any(|(k, _)| k == v),
        _ => false,
    };
    let ok = match key {
        // Booleans.
        "display.night_light"
        | "sound.muted"
        | "sound.system_sounds"
        | "network.wifi"
        | "network.airplane_mode"
        | "network.metered"
        | "power.battery_saver"
        | "storage.sense"
        | "bluetooth.enabled"
        | "bluetooth.discoverable"
        | "bluetooth.auto_connect"
        | "printers.duplex"
        | "personalization.taskbar_clock"
        | "gaming.game_mode"
        | "gaming.fps_overlay"
        | "gaming.capture"
        | "accounts.auto_login"
        | "accounts.require_password_on_wake"
        | "update.auto"
        | "privacy.location"
        | "privacy.microphone"
        | "privacy.camera"
        | "privacy.activity_history"
        | "privacy.nearby_discoverable"
        | "privacy.agent_access"
        | "accessibility.high_contrast"
        | "accessibility.reduce_motion"
        | "accessibility.large_cursor"
        | "accessibility.sticky_keys"
        | "accessibility.screen_reader"
        | "notifications.do_not_disturb" => {
            if as_bool {
                return Ok(());
            }
            return bad("a boolean");
        }
        "display.brightness_pct" | "sound.volume_pct" => int_range(0, 100, 1),
        "display.scale_pct" | "appearance.ui_scale_pct" | "appearance.icon_scale_pct" => {
            int_range(75, 200, 5)
        }
        "appearance.text_scale_pct" | "accessibility.text_scale_pct" => int_range(80, 225, 5),
        "appearance.padding_pct" => int_range(60, 160, 5),
        "appearance.radius_pct" => int_range(0, 200, 10),
        "appearance.taskbar_pct" | "appearance.sidebar_pct" => int_range(75, 150, 5),
        "power.screen_off_min" => int_in(&s::SCREEN_OFF_MINS),
        "power.sleep_min" => int_in(&s::SLEEP_MINS),
        "accounts.lock_after_min" => int_in(&s::LOCK_AFTER_MINS),
        "power.plan" => str_in(&s::POWER_PLANS),
        "power.lid_action" => str_in(&s::LID_ACTIONS),
        "storage.cleanup_schedule" => str_in(&s::CLEANUP_SCHEDULES),
        "printers.color" => str_in(&s::PRINTER_COLORS),
        "personalization.theme" => str_in(&s::THEMES),
        "personalization.accent" => str_in(&s::ACCENTS),
        "personalization.wallpaper" => str_in(&s::WALLPAPERS),
        "gaming.capture_quality" => str_in(&s::CAPTURE_QUALITIES),
        "time.first_day" => str_in(&s::FIRST_DAYS),
        "update.channel" => str_in(&s::UPDATE_CHANNELS),
        "appearance.density_preset" => str_in(&s::DENSITY_PRESETS),
        "appearance.density" => str_in(&["compact", "comfortable", "spacious"]),
        "display.orientation" => str_in(&[
            "landscape",
            "portrait",
            "landscape-flipped",
            "portrait-flipped",
        ]),
        "time.language" => pair_in(&s::LANGUAGES),
        "time.keyboard_layout" => pair_in(&s::KEYBOARD_LAYOUTS),
        "time.time_format" => pair_in(&s::TIME_FORMATS),
        "time.date_format" => pair_in(&s::DATE_FORMATS),
        "default_apps.browser"
        | "default_apps.mail"
        | "default_apps.files"
        | "default_apps.terminal" => match value {
            ConfigValue::String(v) => v.is_empty() || s::valid_desktop_id(v),
            _ => false,
        },
        "printers.default" => match value {
            // A printer name is one argv to lpoptions: never
            // option-shaped, never path/control/invisible
            // shaped, never credential-shaped, and a non-empty
            // name carries a visible alphanumeric identity.
            ConfigValue::String(v) => {
                v.len() <= 128
                    && !v.starts_with('-')
                    && !v.contains("..")
                    && !has_forbidden_text_char(v)
                    && (v.is_empty() || has_visible_alphanumeric(v))
                    && !value_has_credential_shape(v)
            }
            _ => false,
        },
        "display.resolution" => match value {
            ConfigValue::String(v) => {
                v.is_empty()
                    || crate::settings_display::Resolution::parse(v).is_some_and(|r| r.is_valid())
            }
            _ => false,
        },
        "time.timezone" => match value {
            ConfigValue::String(v) => {
                v.is_empty() || crate::settings_time_language::valid_timezone(v)
            }
            _ => false,
        },
        // Not a core-owned key: structural + sensitive checks only.
        _ => return Ok(()),
    };
    if ok {
        Ok(())
    } else {
        bad("a value Settings accepts for this key")
    }
}

/// Unicode bidi controls and zero-width format characters:
/// invisible in the panel, able to reorder or hide text.
/// This is the complete Cf/default-ignorable class
/// (`is_invisible_char`): fillers U+115F/U+1160/U+3164/
/// U+FFA0, Braille blank U+2800, the whole Tags block
/// U+E0000..=U+E0FFF, and U+2028/U+2029 included, so every
/// consumer of this guard shares the one judgement.
pub fn is_bidi_or_zero_width(c: char) -> bool {
    is_invisible_char(c)
}

/// Core keys `validate_known_core_key` owns, for folded
/// identity judgement: a respelling of one of these
/// (`Personalization.Theme`, `personalization-theme`) is
/// refused, never sanitized into the core identity.
const KNOWN_CORE_KEYS: &[&str] = &[
    "accessibility.high_contrast",
    "accessibility.large_cursor",
    "accessibility.reduce_motion",
    "accessibility.screen_reader",
    "accessibility.sticky_keys",
    "accessibility.text_scale_pct",
    "accounts.auto_login",
    "accounts.lock_after_min",
    "accounts.require_password_on_wake",
    "appearance.density",
    "appearance.density_preset",
    "appearance.icon_scale_pct",
    "appearance.padding_pct",
    "appearance.radius_pct",
    "appearance.sidebar_pct",
    "appearance.taskbar_pct",
    "appearance.text_scale_pct",
    "appearance.ui_scale_pct",
    "bluetooth.auto_connect",
    "bluetooth.discoverable",
    "bluetooth.enabled",
    "default_apps.browser",
    "default_apps.files",
    "default_apps.mail",
    "default_apps.terminal",
    "display.brightness_pct",
    "display.night_light",
    "display.orientation",
    "display.resolution",
    "display.scale_pct",
    "gaming.capture",
    "gaming.capture_quality",
    "gaming.fps_overlay",
    "gaming.game_mode",
    "network.airplane_mode",
    "network.metered",
    "network.wifi",
    "notifications.do_not_disturb",
    "personalization.accent",
    "personalization.taskbar_clock",
    "personalization.theme",
    "personalization.wallpaper",
    "power.battery_saver",
    "power.lid_action",
    "power.plan",
    "power.screen_off_min",
    "power.sleep_min",
    "printers.color",
    "printers.default",
    "printers.duplex",
    "privacy.activity_history",
    "privacy.agent_access",
    "privacy.camera",
    "privacy.location",
    "privacy.microphone",
    "privacy.nearby_discoverable",
    "sound.muted",
    "sound.system_sounds",
    "sound.volume_pct",
    "storage.cleanup_schedule",
    "storage.sense",
    "time.date_format",
    "time.first_day",
    "time.keyboard_layout",
    "time.language",
    "time.time_format",
    "time.timezone",
    "update.auto",
    "update.channel",
];

fn validate_import(text: &str) -> Result<Config, String> {
    if text.len() > MAX_IMPORT_BYTES {
        return Err(format!(
            "import too large: {} bytes (max {MAX_IMPORT_BYTES})",
            text.len()
        ));
    }
    // Invisible/control material anywhere in the document
    // (values, keys, comments alike) spoofs the file a human
    // reviews; a single leading BOM is the one benign twin.
    // Malformed lines tombstone the whole import: no partial
    // document ever lands.
    let body = text.strip_prefix('\u{feff}').unwrap_or(text);
    if body
        .chars()
        .any(|c| is_invisible_char(c) || (c.is_control() && !matches!(c, '\t' | '\n' | '\r')))
    {
        return Err("invalid settings file: invisible or control characters".to_string());
    }
    let cfg = Config::parse(text).map_err(|e| {
        format!(
            "invalid settings file: {}",
            bounded_detail(&e.to_string(), MAX_DETAIL_CHARS)
        )
    })?;
    let flat = cfg.flatten();
    if flat.len() > MAX_IMPORT_KEYS {
        return Err(format!(
            "import has {} keys (max {MAX_IMPORT_KEYS})",
            flat.len()
        ));
    }
    fn validate_value(
        key: &str,
        value: &ConfigValue,
        depth: usize,
        budget: &mut usize,
    ) -> Result<(), String> {
        *budget = budget.saturating_sub(1);
        if *budget == 0 {
            return Err(format!(
                "value for {key:?} exceeds the import node budget",
                key = bounded_echo(key)
            ));
        }
        match value {
            ConfigValue::String(s) => {
                if s.chars().take(MAX_VALUE_CHARS + 1).count() > MAX_VALUE_CHARS {
                    return Err(format!(
                        "value for {key:?} exceeds {MAX_VALUE_CHARS} chars",
                        key = bounded_echo(key)
                    ));
                }
                // Invisible format characters are refused in
                // every value: they make a stored label or
                // path render as something other than what it
                // is (Trojan-Source style spoofing in the panel).
                if s.chars().any(is_invisible_char) {
                    return Err(format!(
                        "value for {key:?} contains bidi or zero-width characters",
                        key = bounded_echo(key)
                    ));
                }
                // Extension overrides are single-line scalars
                // the registry replays into rows and backend
                // state files; tab/control characters there can
                // forge extra state lines, so ext values refuse
                // them outright (core values keep the tab
                // allowance their owners already rely on).
                let ext = key.starts_with("ext.");
                if s.chars().any(|c| c.is_control() && (ext || c != '\t')) {
                    return Err(format!(
                        "value for {key:?} contains control characters",
                        key = bounded_echo(key)
                    ));
                }
                Ok(())
            }
            ConfigValue::Float(f) if !f.is_finite() => Err(format!(
                "value for {key:?} is not finite",
                key = bounded_echo(key)
            )),
            ConfigValue::Array(items) => {
                if depth > 4 || items.len() > 1024 {
                    return Err(format!(
                        "value for {key:?} is nested or long beyond limits",
                        key = bounded_echo(key)
                    ));
                }
                items
                    .iter()
                    .try_for_each(|v| validate_value(key, v, depth + 1, budget))
            }
            // Inline tables survive flattening as array elements:
            // recurse with the same checks, and judge table keys
            // as identities, or a bidi / non-finite / overlong /
            // invisible-keyed leaf rides in unvalidated.
            ConfigValue::Table(map) => {
                if depth > 4 || map.len() > 1024 {
                    return Err(format!(
                        "value for {key:?} is nested or long beyond limits",
                        key = bounded_echo(key)
                    ));
                }
                for (inner_key, inner) in map {
                    if inner_key.is_empty()
                        || inner_key.len() > MAX_KEY_BYTES
                        || !has_visible_alphanumeric(inner_key)
                        || has_forbidden_text_char(inner_key)
                    {
                        return Err(format!(
                            "value for {key:?} contains an invalid table key",
                            key = bounded_echo(key)
                        ));
                    }
                    validate_value(key, inner, depth + 1, budget)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
    // Aggregate node budget across the whole document, so many
    // individually-legal arrays cannot flood validation.
    let mut budget = 65_536usize;
    for (key, value) in &flat {
        if key.is_empty()
            || key.len() > MAX_KEY_BYTES
            || key
                .split('.')
                .any(|seg| seg.is_empty() || !seg.chars().any(|c| c.is_ascii_alphanumeric()))
            || !key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            return Err(format!(
                "invalid key in import: {:?}",
                bounded_detail(key, 64)
            ));
        }
        validate_value(key, value, 0, &mut budget)?;
        if !is_sensitive_key(key) {
            validate_known_core_key(key, value)?;
        }
    }
    Ok(cfg)
}

/// One import analysis shared by preview and apply, so the
/// two can never diverge: accepted entries are exactly the
/// preview's changed plus unchanged keys. Refused, in either
/// order and most-restrictive: sensitive/posture keys,
/// credential-shaped values, folded respellings of known
/// core keys, folded-duplicate groups (every spelling in
/// the group), folded collisions with a different exact key
/// already in the current document, and prefix conflicts
/// that would silently drop a stored table or scalar.
fn analyze_import(
    current: &Config,
    text: &str,
) -> Result<(ImportPreview, Vec<(String, ConfigValue)>), String> {
    let incoming = validate_import(text)?;
    let flat = incoming.flatten();
    let current_flat = current.flatten();
    let current_over_budget = current_flat.len() > MAX_IMPORT_KEYS * 4;
    let mut current_folded: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    let mut current_keys: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    if !current_over_budget {
        for (key, _) in &current_flat {
            current_keys.insert(key.clone());
            if let Some(folded) = folded_key_identity(key) {
                current_folded.entry(folded).or_insert_with(|| key.clone());
            }
        }
    }
    let known_folded: std::collections::BTreeSet<String> = KNOWN_CORE_KEYS
        .iter()
        .filter_map(|key| folded_key_identity(key))
        .collect();
    let mut incoming_folded_counts: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    for (key, _) in &flat {
        if let Some(folded) = folded_key_identity(key) {
            *incoming_folded_counts.entry(folded).or_insert(0) += 1;
        }
    }
    let prefix_conflict = |key: &str| -> bool {
        // An ancestor leaf in current would be replaced by a
        // table, or a descendant leaf dropped by a scalar.
        let mut ancestor = key;
        while let Some((parent, _)) = ancestor.rsplit_once('.') {
            if current_keys.contains(parent) {
                return true;
            }
            ancestor = parent;
        }
        let prefix = format!("{key}.");
        current_keys
            .range(prefix.clone()..)
            .next()
            .is_some_and(|existing| existing.starts_with(&prefix))
    };
    let mut changed = Vec::new();
    let mut refused = Vec::new();
    let mut accepted = Vec::new();
    let mut unchanged = 0;
    for (key, value) in flat {
        let folded = folded_key_identity(&key);
        let folded_duplicate = folded
            .as_ref()
            .is_some_and(|f| incoming_folded_counts.get(f).copied().unwrap_or(0) > 1);
        let folded_known_respelling = folded.as_ref().is_some_and(|f| known_folded.contains(f))
            && !KNOWN_CORE_KEYS.contains(&key.as_str());
        let folded_collision = folded.as_ref().is_some_and(|f| {
            current_folded
                .get(f)
                .is_some_and(|existing| existing != &key)
        });
        if current_over_budget
            || folded_duplicate
            || folded_known_respelling
            || folded_collision
            || prefix_conflict(&key)
            || is_sensitive_key(&key)
            || config_value_has_credentials(&value)
        {
            refused.push(key);
        } else if current.get(&key) == Some(&value) {
            unchanged += 1;
            accepted.push((key, value));
        } else {
            changed.push(key.clone());
            accepted.push((key, value));
        }
    }
    changed.sort();
    refused.sort();
    Ok((
        ImportPreview {
            changed,
            unchanged,
            refused,
        },
        accepted,
    ))
}

/// Diff an import against the current document without writing.
pub fn import_preview(current: &Config, text: &str) -> Result<ImportPreview, String> {
    Ok(analyze_import(current, text)?.0)
}

/// Apply a validated import as a merge (keys absent from the import
/// survive; sensitive keys never land). Returns the preview that
/// was applied so callers can report exactly what changed.
pub fn import_apply(current: &Config, text: &str) -> Result<(Config, ImportPreview), String> {
    let (preview, accepted) = analyze_import(current, text)?;
    let mut out = current.clone();
    for (key, value) in accepted {
        out.set(&key, value);
    }
    Ok((out, preview))
}

// -------------------------------------------------- import applet resync

/// One applet-backend module an import touched, with everything
/// needed to resync it after the merged document is written.
#[derive(Clone, PartialEq, Eq)]
pub struct ImportAppletResync {
    pub module: String,
    /// Native keys the import changed to a string value — the
    /// keys the backend sync must carry.
    pub changed_keys: Vec<String>,
    /// Native keys the import changed that no backend sync can
    /// carry: non-string values (overrides are strings) and
    /// action keys (`host.*`, `uninstall.target`). They stay
    /// stored-only and are reported as such, never claimed as
    /// backend-applied.
    pub stored_only_keys: Vec<String>,
    /// The module's full string override set in the merged
    /// document (native key -> value), mirroring a confirmed
    /// row write: resyncing only the changed keys would drop
    /// pre-existing overrides from a missing/stale backend
    /// state file. Sensitive keys and URL-credential values
    /// are excluded — an import-triggered resync must not push
    /// them into backend/consumer files.
    pub overrides: Vec<(String, String)>,
}

impl std::fmt::Debug for ImportAppletResync {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Overrides are audit echo: a credential-named native
        // key redacts its value, every value renders bounded
        // and detail-redacted.
        let overrides: Vec<String> = self
            .overrides
            .iter()
            .take(8)
            .map(|(key, value)| {
                let shown = if credential_name(key) {
                    REDACTED.to_string()
                } else {
                    bounded_detail(value, 64)
                };
                format!("{}={shown}", bounded_render(key, 64))
            })
            .collect();
        f.debug_struct("ImportAppletResync")
            .field("module", &bounded_render(&self.module, 64))
            .field(
                "changed_keys",
                &bounded_debug_items(&self.changed_keys, |k| bounded_render(k, 64)),
            )
            .field(
                "stored_only_keys",
                &bounded_debug_items(&self.stored_only_keys, |k| bounded_render(k, 64)),
            )
            .field("overrides", &overrides)
            .finish()
    }
}

/// Plan the applet resync for an applied import: group the
/// preview's changed keys by applet-backend module. Core keys
/// (the system batch owns them), extension modules without a
/// backend, and sensitive keys (refused by the preview, so
/// they should never appear — excluded defensively, e.g.
/// `ext.family.*`) plan nothing. Pure: callers can show the
/// plan in a dry-run preview before anything is written.
/// Changed-key budget judgement shared by the resync and
/// system-batch executors: a forged flood vec, or one carrying
/// an overlong/invisible identity, refuses whole before any
/// backend or runner sees it, instead of claiming the
/// unscanned tail applied.
fn changed_over_budget(changed: &[String]) -> bool {
    changed.len() > MAX_CHANGED_KEYS
        || changed
            .iter()
            .any(|key| key.len() > MAX_KEY_BYTES || has_forbidden_text_char(key))
}

pub fn import_applet_resync_plan(merged: &Config, changed: &[String]) -> Vec<ImportAppletResync> {
    if changed_over_budget(changed) {
        // Honest bounded refusal, named in the plan rather
        // than silently planning nothing over budget.
        return vec![ImportAppletResync {
            module: "import".to_string(),
            changed_keys: Vec::new(),
            stored_only_keys: vec!["<changed keys over budget>".to_string()],
            overrides: Vec::new(),
        }];
    }
    // Deduped sets per module: a duplicate flood clones no
    // native key twice, and each module's key set is capped
    // with the excess named stored-only.
    const MAX_MODULE_KEYS: usize = 1024;
    let mut by_module: std::collections::BTreeMap<
        String,
        (
            std::collections::BTreeSet<String>,
            std::collections::BTreeSet<String>,
            usize,
        ),
    > = std::collections::BTreeMap::new();
    for key in changed {
        let Some(rest) = key.strip_prefix("ext.") else {
            continue;
        };
        let Some((module, native)) = rest.split_once('.') else {
            continue;
        };
        if native.is_empty()
            || !has_visible_alphanumeric(native)
            || native.split('.').any(|seg| seg.is_empty())
            || !settings_applet_backends::has_backend(module)
            || is_sensitive_key(key)
        {
            continue;
        }
        let syncable = !native.starts_with("host.")
            && native != "uninstall.target"
            && matches!(merged.get(key), Some(ConfigValue::String(v))
                if v.chars().take(MAX_VALUE_CHARS + 1).count() <= MAX_VALUE_CHARS
                    && !has_forbidden_text_char(v)
                    && !value_has_credential_shape(v));
        let entry = by_module.entry(module.to_string()).or_default();
        let set = if syncable { &mut entry.0 } else { &mut entry.1 };
        if set.len() >= MAX_MODULE_KEYS && !set.contains(native) {
            entry.2 += 1;
        } else {
            set.insert(native.to_string());
        }
    }
    by_module
        .into_iter()
        .map(|(module, (changed_set, mut stored_set, excess))| {
            if excess > 0 {
                stored_set.insert(format!("<{excess} more over budget>"));
            }
            let prefix = format!("ext.{module}.");
            let raw_overrides =
                crate::settings_registry::flatten_config_strings(merged, &format!("ext.{module}"));
            // Folded-duplicate override identities all stay
            // out of the backend, in either order.
            let mut folded_counts: std::collections::BTreeMap<String, usize> =
                std::collections::BTreeMap::new();
            for (k, _) in raw_overrides.iter().take(MAX_MODULE_KEYS * 2) {
                if let Some(folded) = folded_key_identity(k) {
                    *folded_counts.entry(folded).or_insert(0) += 1;
                }
            }
            let mut overrides: Vec<(String, String)> = Vec::new();
            let mut override_bytes = 0usize;
            for (k, v) in raw_overrides {
                if overrides.len() >= MAX_MODULE_KEYS || override_bytes > 256 * 1024 {
                    break;
                }
                if is_sensitive_key(&k)
                    || value_has_credential_shape(&v)
                    || has_forbidden_text_char(&v)
                    || v.chars().take(MAX_VALUE_CHARS + 1).count() > MAX_VALUE_CHARS
                    || folded_key_identity(&k)
                        .is_some_and(|folded| folded_counts.get(&folded).copied().unwrap_or(0) > 1)
                {
                    continue;
                }
                let Some(native) = k.strip_prefix(&prefix) else {
                    continue;
                };
                if native.is_empty()
                    || native.len() > MAX_KEY_BYTES
                    || !has_visible_alphanumeric(native)
                    || native.starts_with("host.")
                    || native == "uninstall.target"
                {
                    continue;
                }
                override_bytes += native.len() + v.len();
                overrides.push((native.to_string(), v));
            }
            overrides.sort();
            ImportAppletResync {
                module,
                changed_keys: changed_set.into_iter().collect(),
                stored_only_keys: stored_set.into_iter().collect(),
                overrides,
            }
        })
        .collect()
}

/// Outcome of resyncing one affected applet module after an
/// import. `ok` is false only when the backend sync refused
/// (e.g. corrupt state, preserved byte-for-byte): the imported
/// values are then stored in settings but NOT applied to the
/// applet, and callers must not report the import as fully
/// applied. Stored-only keys and host-executor legs are
/// reported in `note` without flipping `ok`, mirroring
/// confirmed writes and reset/clear resync.
#[derive(Clone, PartialEq, Eq)]
pub struct ImportResyncOutcome {
    pub module: String,
    pub ok: bool,
    pub note: String,
}

impl std::fmt::Debug for ImportResyncOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportResyncOutcome")
            .field("module", &bounded_render(&self.module, 64))
            .field("ok", &self.ok)
            .field("note", &bounded_detail(&self.note, MAX_DETAIL_CHARS))
            .finish()
    }
}

/// Resync every applet module an import changed, against
/// explicit backend roots and host runner (tests inject both).
/// Semantics mirror reset/clear (`resync_cleared_applets`) and
/// confirmed row writes: full override set into
/// `sync_module` (external consumers synced inside it,
/// corrupt state refused fail-closed), then the round-2 host
/// executor where one exists. Call after the merged document
/// is written; a module whose changed keys are all stored-only
/// is reported without touching its backend. Overrides are
/// judged in the plan before either executor sees them:
/// credential-shaped keys/values never reach a backend state
/// file or a host argv.
pub fn resync_imported_applets_with(
    roots: &BackendRoots,
    merged: &Config,
    changed: &[String],
    runner: &dyn CommandRunner,
    os: OsKind,
) -> Vec<ImportResyncOutcome> {
    if changed_over_budget(changed) {
        return vec![ImportResyncOutcome {
            module: "import".to_string(),
            ok: false,
            note: "import: changed keys over budget; backend not resynced".to_string(),
        }];
    }
    import_applet_resync_plan(merged, changed)
        .into_iter()
        .map(|plan| {
            let stored_only = if plan.stored_only_keys.is_empty() {
                String::new()
            } else {
                format!(
                    "; {} imported key(s) stay stored-only (non-string or action keys \
                     are not backend preferences): {}",
                    plan.stored_only_keys.len(),
                    bounded_debug_items(&plan.stored_only_keys, |k| bounded_render(k, 64))
                        .join(", ")
                )
            };
            if plan.changed_keys.is_empty() {
                return ImportResyncOutcome {
                    module: plan.module.clone(),
                    ok: true,
                    note: bounded_detail(
                        &format!("{}: backend not resynced{stored_only}", plan.module),
                        MAX_DETAIL_CHARS * 2,
                    ),
                };
            }
            match settings_applet_backends::sync_module(roots, &plan.module, &plan.overrides) {
                Ok(report) => {
                    let mut note = format!("{}: {}{stored_only}", plan.module, report.suffix());
                    if let Some(out) = settings_applet_backends::applet_host_outcome(
                        roots,
                        &plan.module,
                        runner,
                        os,
                    ) {
                        note.push_str(&format!("; host: {}", out.message));
                    }
                    ImportResyncOutcome {
                        module: plan.module,
                        ok: true,
                        note: bounded_detail(&note, MAX_DETAIL_CHARS * 2),
                    }
                }
                Err(e) => ImportResyncOutcome {
                    module: plan.module.clone(),
                    ok: false,
                    note: bounded_detail(
                        &format!(
                            "{:?}: backend resync failed: {e}; imported values are stored \
                             in settings but not applied to the applet backend{stored_only}",
                            bounded_echo(&plan.module)
                        ),
                        MAX_DETAIL_CHARS,
                    ),
                },
            }
        })
        .collect()
}

/// [`resync_imported_applets_with`] against the real backend
/// roots and system runner — the one call import-apply
/// callers (CLI, agent) make after writing the merged
/// document.
pub fn resync_imported_applets(merged: &Config, changed: &[String]) -> Vec<ImportResyncOutcome> {
    let roots = settings_applet_backends::default_roots();
    let runner = crate::settings_backends::SystemRunner {
        timeout: std::time::Duration::from_secs(20),
    };
    resync_imported_applets_with(&roots, merged, changed, &runner, OsKind::current())
}

// -------------------------------------------------- import core system batch
//
// The applet resync above only reaches `ext.*` modules with a
// backend state file. Everything else an import can change
// that has a system/host follow-through is the batch engine's
// surface (`settings_apply_engine::run_config_change_batch`):
// core keys with a backend plan (`row_id_for_config_key`:
// power timeouts, night light, language/keyboard, system
// sounds, metered, battery saver, bluetooth discoverable,
// printer options, lid action, lock timing, location,
// accessibility toggles), the core host-surface keys
// (privacy microphone/camera/activity, storage sense/
// cleanup, high contrast/text scale, time/date format,
// first day), and `ext.<module>.*` overrides on host pages
// (round-1 surfaces plus the nine non-applet pages — gaming,
// sound, display, ...), which have no applet backend for the
// resync to reach. The CLI import has always run this batch
// after writing; the agent import did not, so those imported
// values landed in the document and were reported as a plain
// successful import while the system kept the old values.
// These helpers are the one call both shapes of caller make:
// plan (dry-run naming, executes nothing) and run (confirmed,
// best-effort, merged document injected — never reloaded from
// disk, where a corrupt/racing file would silently default).

/// One step the core system batch would run for an import,
/// named for dry-run previews and confirmation prompts.
#[derive(Clone, PartialEq, Eq)]
pub struct ImportSystemStep {
    /// Batch step id: a core row id (`power.sleep`) or a host
    /// surface id (`host.gaming`).
    pub id: &'static str,
    /// Whether running it needs confirmation (host surfaces
    /// always do; core rows per their plan). A confirmed
    /// import already carries that confirmation.
    pub gated: bool,
    /// Set when no safe plan could be formed for the imported
    /// value: the step will report stored-only with this
    /// reason instead of running, and previews must say so.
    pub unplannable: Option<String>,
}

impl std::fmt::Debug for ImportSystemStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportSystemStep")
            .field("id", &self.id)
            .field("gated", &self.gated)
            .field(
                "unplannable",
                &self
                    .unplannable
                    .as_ref()
                    .map(|reason| bounded_detail(reason, MAX_DETAIL_CHARS)),
            )
            .finish()
    }
}

/// Executor pre-judgement for the system batch: an
/// over-budget changed set, an invalid identity, a
/// credential-named key carrying a string/container value,
/// or any credential-shaped/invisible/overlong merged value
/// refuses the whole batch before the runner sees anything.
/// Posture booleans (location, microphone) are the batch's
/// legitimate work and judge clean.
fn system_batch_refusal(merged: &Config, changed: &[String]) -> Option<&'static str> {
    if changed_over_budget(changed) {
        return Some("changed keys over budget; system batch not run");
    }
    for key in changed {
        if !has_visible_alphanumeric(key) {
            return Some("changed key has no visible identity; system batch not run");
        }
        if let Some(value) = merged.get(key) {
            let credential_value = matches!(
                value,
                ConfigValue::String(_) | ConfigValue::Array(_) | ConfigValue::Table(_)
            ) && credential_name(key);
            if credential_value || config_value_has_credentials(value) {
                return Some("credential-shaped imported value; system batch not run");
            }
            if let ConfigValue::String(v) = value {
                if has_forbidden_text_char(v)
                    || v.chars().take(MAX_VALUE_CHARS + 1).count() > MAX_VALUE_CHARS
                {
                    return Some("imported value over limits; system batch not run");
                }
            }
        }
    }
    None
}

/// Name the core system batch steps for an import without
/// executing anything: core backend-plan rows, unplannable
/// core rows (named, with the reason), and one host-surface
/// step per touched surface. Stored-only keys (theme, volume,
/// radios with their own effect path, applet-backend ext
/// keys the resync owns) plan nothing.
pub fn import_system_batch_plan(
    snap: &settings::Snapshot,
    current: &Config,
    merged: &Config,
    changed: &[String],
) -> Vec<ImportSystemStep> {
    use crate::settings_apply_engine as engine;
    if let Some(reason) = system_batch_refusal(merged, changed) {
        return vec![ImportSystemStep {
            id: "host.import",
            gated: true,
            unplannable: Some(reason.to_string()),
        }];
    }
    let old = settings::Settings::from_config(current);
    let new = settings::Settings::from_config(merged);
    let (steps, unplannable) = engine::steps_for_config_change(snap, &old, &new, changed);
    let mut plan: Vec<ImportSystemStep> = steps
        .iter()
        .map(|s| ImportSystemStep {
            id: s.id(),
            gated: s.plan.confirmation_required,
            unplannable: None,
        })
        .collect();
    plan.extend(
        unplannable
            .into_iter()
            .map(|(id, reason)| ImportSystemStep {
                id,
                gated: false,
                unplannable: Some(bounded_detail(&reason, MAX_DETAIL_CHARS)),
            }),
    );
    let mut host_modules: Vec<&'static str> = Vec::new();
    for key in changed {
        // Mirror the runner: a key with a precise core plan
        // does not also trigger the whole-page host executor,
        // so the preview must not name a host step that will
        // never run (power.sleep_min, printers.default, ...).
        if engine::row_id_for_config_key(key).is_some() {
            continue;
        }
        if let Some(module) = engine::host_module_for_config_key(key) {
            if !host_modules.contains(&module) {
                host_modules.push(module);
            }
        }
    }
    plan.extend(host_modules.into_iter().map(|module| ImportSystemStep {
        id: engine::host_step_id(module),
        gated: true,
        unplannable: None,
    }));
    plan
}

/// Run the core system batch for a confirmed import, against
/// an injected runner/snapshot (tests). Best-effort like the
/// CLI: the document is already written, so a failed step is
/// reported stored-only/partial in the report — never rolled
/// back into desync, never upgraded to applied. Corrupt host
/// overrides refuse their surface fail-closed inside the
/// executors and surface here as stored-only steps.
pub fn run_import_system_batch_with(
    runner: &dyn CommandRunner,
    snap: &settings::Snapshot,
    current: &Config,
    merged: &Config,
    changed: &[String],
) -> Result<crate::settings_apply_engine::BatchReport, crate::settings_apply_engine::BatchError> {
    use crate::settings_apply_engine::{BatchOptions, FailurePolicy, StepOutcome, StepReport};
    if let Some(reason) = system_batch_refusal(merged, changed) {
        // Refused whole, before execution: the runner sees
        // nothing and the report claims stored-only, never
        // applied.
        return Ok(crate::settings_apply_engine::BatchReport {
            steps: vec![StepReport {
                id: "host.import",
                label: "host.import".to_string(),
                outcome: StepOutcome::StoredOnly {
                    reason: reason.to_string(),
                },
            }],
            dry_run: false,
        });
    }
    crate::settings_apply_engine::run_config_change_batch_with_cfg(
        runner,
        snap,
        &settings::Settings::from_config(current),
        &settings::Settings::from_config(merged),
        changed,
        BatchOptions {
            confirmed: true,
            dry_run: false,
            policy: FailurePolicy::BestEffort,
        },
        merged,
    )
}

/// [`run_import_system_batch_with`] against the live snapshot
/// and system runner — the call a confirmed import-apply
/// makes after writing the merged document and resyncing
/// applet backends, mirroring the CLI import order.
pub fn run_import_system_batch(
    current: &Config,
    merged: &Config,
    changed: &[String],
) -> Result<crate::settings_apply_engine::BatchReport, String> {
    let snap = settings::snapshot();
    let runner = crate::settings_backends::SystemRunner::default();
    run_import_system_batch_with(&runner, &snap, current, merged, changed)
        .map_err(|e| bounded_detail(&e.to_string(), MAX_DETAIL_CHARS))
}

/// Every extension override key (`ext.*`) currently stored.
/// Reset-all captures this before clearing so applet backends
/// can resync exactly the keys that were removed (see
/// `settings_registry::resync_cleared_applets`); without the
/// capture the backend state files keep serving cleared
/// values.
pub fn ext_override_keys(cfg: &Config) -> Vec<String> {
    cfg.flatten()
        .into_iter()
        .map(|(k, _)| k)
        .filter(|k| k.starts_with("ext."))
        .collect()
}

/// Remove every extension override (`ext.*`) — the half of
/// reset-all the core category reset never reached. Returns the
/// number of overrides removed.
pub fn reset_ext_overrides(cfg: &mut Config) -> usize {
    let keys = ext_override_keys(cfg);
    let n = keys.len();
    for k in keys {
        cfg.remove(&k);
    }
    n
}

// -------------------------------------------------------------- history

pub const MAX_HISTORY_ENTRIES: usize = 200;

#[derive(Clone, PartialEq, Eq)]
pub struct HistoryEntry {
    pub unix_secs: i64,
    pub id: String,
    pub value: String,
}

impl std::fmt::Debug for HistoryEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HistoryEntry")
            .field("unix_secs", &self.unix_secs)
            .field("id", &bounded_render(&self.id, 64))
            .field("value", &history_value(&self.id, &self.value))
            .finish()
    }
}

pub fn history_path() -> PathBuf {
    let mut p = settings::Settings::file_path();
    p.set_file_name("settings-history.log");
    p
}

fn sanitize_field(s: &str) -> String {
    // Bounded scan window first: control characters become
    // spaces (one entry stays one line); invisible format
    // characters are stripped entirely so a planted log cannot
    // make an id or value render as something other than what
    // it is. Material past the window is never copied.
    s.chars()
        .take(4096)
        .filter(|c| !is_invisible_char(*c))
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(320)
        .collect()
}

/// Audit judgement for one history value: a credential-named
/// id (folded/leet/encoded spellings included), a family-
/// child id, or an id with no visible identity redacts the
/// whole value; any other value is detail-redacted, so a
/// credential assignment or bearer/basic material inside it
/// never lands, while benign twins (`session timeout`,
/// `cookie banner`, `passage=west`, `require-password=true`,
/// posture booleans) stay exact.
fn history_value(id: &str, value: &str) -> String {
    let segments = if id.len() <= MAX_IDENTITY_BYTES {
        key_segments(id)
    } else {
        Vec::new()
    };
    let family_child = segments.iter().any(|seg| seg == "family")
        && segments
            .iter()
            .any(|seg| matches!(seg.as_str(), "child" | "children" | "kid" | "kids" | "ext"));
    if id.len() > MAX_IDENTITY_BYTES
        || !has_visible_alphanumeric(id)
        || credential_name(id)
        || family_child
        || value_has_url_credentials(value)
    {
        return REDACTED.to_string();
    }
    if value_has_credential_shape(value) {
        sanitize_field(&bounded_detail(value, MAX_DETAIL_CHARS))
    } else {
        // Benign value: invisible material strips, control
        // becomes a space, and over-cap renders bounded with
        // length and tail hash.
        if value.chars().take(MAX_DETAIL_CHARS + 1).count() <= MAX_DETAIL_CHARS {
            sanitize_field(value)
        } else {
            sanitize_field(&bounded_render(value, MAX_DETAIL_CHARS))
        }
    }
}

/// One history line: `<unix>\t<id>\t<value>` with sensitive values
/// redacted at write time, never merely hidden on read. The id
/// renders bounded (head, length, tail hash over cap) so two
/// distinct flood ids never collide into one line identity.
pub fn history_line(unix_secs: i64, id: &str, value: &str) -> String {
    let clean_id = sanitize_field(&bounded_render(id, MAX_DETAIL_CHARS));
    let v = history_value(id, value);
    format!("{unix_secs}\t{clean_id}\t{v}")
}

pub fn parse_history(text: &str) -> Vec<HistoryEntry> {
    // Bounded even for direct callers: a planted multi-MB log
    // yields at most the newest-cap worth of entries, and each
    // field is sanitized/capped like the write path. The tail
    // is taken, not the head: history is append-only, so the
    // newest entries are at the end and a head-take would
    // freeze the panel on the oldest 800 lines forever.
    // Ring of the last cap*4 lines: collecting every line
    // reference first materialised a planted multi-MB log
    // whole before the tail was taken.
    let mut tail: std::collections::VecDeque<&str> = std::collections::VecDeque::new();
    for line in text.lines() {
        if tail.len() >= MAX_HISTORY_ENTRIES * 4 {
            tail.pop_front();
        }
        tail.push_back(line);
    }
    tail.iter()
        .filter_map(|line| {
            let mut parts = line.splitn(3, '\t');
            let unix_secs: i64 = parts.next()?.trim().parse().ok()?;
            let raw_id = parts.next()?.trim();
            // An id with no visible identity is refused, never
            // sanitized into a different valid identity.
            if !has_visible_alphanumeric(raw_id) {
                return None;
            }
            let id = sanitize_field(&bounded_render(raw_id, MAX_DETAIL_CHARS));
            let raw_value = parts.next().unwrap_or("");
            // Redact on parse too, judged on the raw id: a
            // hand-edited log must not become a disclosure
            // channel, for credential keys or credential-
            // shaped values alike.
            let value = history_value(raw_id, raw_value);
            Some(HistoryEntry {
                unix_secs,
                id,
                value,
            })
        })
        .collect()
}

/// Append one entry, trimming the file to the newest
/// `MAX_HISTORY_ENTRIES`. Best-effort: history must never block a
/// settings write, so errors are returned for logging, not raised
/// into the apply path by callers.
pub fn record_history(id: &str, value: &str) -> std::io::Result<()> {
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let path = history_path();
    let mut entries = parse_history(&read_history_tail(&path));
    entries.push(HistoryEntry {
        unix_secs: unix,
        id: sanitize_field(&bounded_render(id, MAX_DETAIL_CHARS)),
        value: history_value(id, value),
    });
    if entries.len() > MAX_HISTORY_ENTRIES {
        entries.drain(..entries.len() - MAX_HISTORY_ENTRIES);
    }
    let mut text = String::new();
    for e in &entries {
        text.push_str(&history_line(e.unix_secs, &e.id, &e.value));
        text.push('\n');
    }
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            std::fs::create_dir_all(dir)?;
        }
    }
    // Unique create_new temp: a predictable name would let a
    // pre-planted symlink redirect the truncate onto another file.
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = path.with_extension(format!("log.tmp-{}-{nonce}", std::process::id()));
    let write_tmp = |tmp: &std::path::Path| -> std::io::Result<()> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()
    };
    if let Err(e) = write_tmp(&tmp) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    match std::fs::rename(&tmp, &path) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// Bounded tail read: the log is capped at write time, but a
/// planted or corrupted oversized file must not be slurped whole.
fn read_history_tail(path: &std::path::Path) -> String {
    use std::io::{Read, Seek, SeekFrom};
    const MAX_HISTORY_BYTES: u64 = 256 * 1024;
    // Non-blocking regular-only single open: opening a
    // planted FIFO would block the Settings panel forever,
    // and a metadata-then-open pair lets a swap slip one in.
    let Ok(mut f) = crate::core::open_regular_nonblocking(path, true) else {
        return String::new();
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let start = len.saturating_sub(MAX_HISTORY_BYTES);
    if start > 0 && f.seek(SeekFrom::Start(start)).is_err() {
        return String::new();
    }
    let mut buf = Vec::new();
    if f.take(MAX_HISTORY_BYTES).read_to_end(&mut buf).is_err() {
        return String::new();
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    if start > 0 {
        // Drop the partial first line the seek landed inside.
        match text.find('\n') {
            Some(i) => text[i + 1..].to_string(),
            None => String::new(),
        }
    } else {
        text
    }
}

pub fn recent_history(limit: usize) -> Vec<HistoryEntry> {
    let mut entries = parse_history(&read_history_tail(&history_path()));
    // Redact again on read: a hand-edited log must not become a
    // disclosure channel for sensitive values.
    for e in &mut entries {
        e.value = history_value(&e.id, &e.value);
        e.id = sanitize_field(&bounded_render(&e.id, MAX_DETAIL_CHARS));
    }
    entries.reverse();
    entries.truncate(limit.min(MAX_HISTORY_ENTRIES));
    entries
}

// ------------------------------------------------- control panel wiring

#[derive(Clone, PartialEq, Eq)]
pub enum AppletActivation {
    /// Switch the Settings panel to this category, scrolled to
    /// the applet's anchor row. `page`/`anchor` are the launch
    /// plan's own target, carried through so the integrator can
    /// resolve the anchor instead of dropping it.
    OpenCategory {
        category: Category,
        page: &'static str,
        anchor: &'static str,
        requires_confirmation: bool,
    },
    /// Registry-authored sibling binary + fixed argv; the shell
    /// launches it (never caller-supplied).
    LaunchSibling {
        program: String,
        args: Vec<String>,
        requires_confirmation: bool,
    },
    /// Filtered Control Panel collection view.
    Collection {
        filter: &'static str,
        requires_confirmation: bool,
    },
    /// Honest refusal with the registry's reason.
    Unavailable(String),
}

impl std::fmt::Debug for AppletActivation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AppletActivation::OpenCategory {
                category,
                page,
                anchor,
                requires_confirmation,
            } => f
                .debug_struct("OpenCategory")
                .field("category", category)
                .field("page", page)
                .field("anchor", anchor)
                .field("requires_confirmation", requires_confirmation)
                .finish(),
            AppletActivation::LaunchSibling {
                program,
                args,
                requires_confirmation,
            } => {
                // Argv Debug is audit echo: credential-key or
                // marker arguments consume the next element,
                // and every element renders bounded/redacted.
                let mut consume_next = false;
                let rendered: Vec<String> = args
                    .iter()
                    .take(16)
                    .map(|arg| {
                        if consume_next {
                            consume_next = false;
                            return "[redacted]".to_string();
                        }
                        let bare = arg.trim_start_matches('-');
                        if credential_name(bare)
                            || matches!(key_segments(bare).concat().as_str(), "bearer" | "basic")
                        {
                            consume_next = true;
                        }
                        bounded_detail(arg, 64)
                    })
                    .collect();
                f.debug_struct("LaunchSibling")
                    .field("program", &bounded_render(program, 64))
                    .field("args", &rendered)
                    .field("requires_confirmation", requires_confirmation)
                    .finish()
            }
            AppletActivation::Collection {
                filter,
                requires_confirmation,
            } => f
                .debug_struct("Collection")
                .field("filter", filter)
                .field("requires_confirmation", requires_confirmation)
                .finish(),
            AppletActivation::Unavailable(reason) => f
                .debug_tuple("Unavailable")
                .field(&bounded_detail(reason, MAX_DETAIL_CHARS))
                .finish(),
        }
    }
}

/// Exact slug identity for applet/page/module lookup: a
/// confusable, invisible, padded or flood spelling never
/// matches the catalogue identity it imitates, and is never
/// sanitized into it.
fn is_slug_identity(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 64
        && text
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && text
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_'))
}

impl AppletActivation {
    /// Admin applets and Credential Manager must be confirmed
    /// by the integrator before anything opens or launches;
    /// the flag travels with the activation so it cannot be
    /// dropped between plan and execution.
    pub fn requires_confirmation(&self) -> bool {
        match self {
            AppletActivation::OpenCategory {
                requires_confirmation,
                ..
            }
            | AppletActivation::LaunchSibling {
                requires_confirmation,
                ..
            }
            | AppletActivation::Collection {
                requires_confirmation,
                ..
            } => *requires_confirmation,
            AppletActivation::Unavailable(_) => false,
        }
    }
}

/// Settings page slug (applet mapping) -> panel category. Every
/// page in the applet catalogue's allowlist resolves; the
/// category is the one the registry actually hosts the module
/// under (notifications under Sound, search under Startup,
/// multitasking under Personalization), so an applet click and
/// a deep link land on the same page.
pub fn category_for_page(page: &str) -> Option<Category> {
    if !is_slug_identity(page) {
        return None;
    }
    Some(match page {
        "display" => Category::Display,
        "personalization" => Category::Personalization,
        "sound" => Category::Sound,
        "notifications" => Category::Sound,
        "network" => Category::Network,
        "power" => Category::Power,
        "storage" => Category::Storage,
        "devices" | "bluetooth" => Category::Bluetooth,
        "printers" => Category::Printers,
        "apps" | "default-apps" => Category::DefaultApps,
        "startup" => Category::Startup,
        "search" => Category::Startup,
        "gaming" => Category::Gaming,
        "accounts" | "users" => Category::Users,
        "time-language" | "time" | "language" => Category::TimeLanguage,
        "update" | "system-update" => Category::Update,
        "privacy" | "privacy-security" => Category::Privacy,
        "accessibility" | "input" => Category::Accessibility,
        "multitasking" => Category::Personalization,
        "control-panel" => Category::DefaultApps,
        "advanced" | "troubleshooting" | "policy" | "config_editor" => Category::Update,
        "scheduler" => Category::Startup,
        "storage_spaces" | "optimize" => Category::Storage,
        "color" => Category::Display,
        "fonts" => Category::Personalization,
        "charmap" => Category::Accessibility,
        "remote" | "phone_modem" => Category::Network,
        "power_plans" => Category::Power,
        "graphics_diag" => Category::Display,
        "family" => Category::Users,
        "explorer_options" => Category::Personalization,
        "speech" => Category::Accessibility,
        _ => return None,
    })
}

/// Registry module slug behind an applet page slug, when the
/// page is an extension module (`privacy-security` ->
/// `privacy_security`, `system-update` -> `system_update`).
pub fn module_for_page(page: &str) -> Option<&'static str> {
    if !is_slug_identity(page) {
        return None;
    }
    Some(match page {
        "privacy-security" => "privacy_security",
        "system-update" => "system_update",
        "time-language" => "time_language",
        "control-panel" => "control_applets",
        other => crate::settings_registry::page_for_module(other)?.module,
    })
}

/// Resolve an applet anchor to a row index in the target
/// category's row list, for scroll/focus on open. Exact
/// `ext.<module>.<anchor>` first, then any row of that module
/// whose id carries the anchor as a segment, then the module
/// header row — the anchor always lands somewhere honest on
/// its own page rather than at the top of the category.
pub fn resolve_anchor_row(row_ids: &[String], page: &str, anchor: &str) -> Option<usize> {
    // Anchor identity judged before any clone or scan: exact
    // ASCII slug segments only, bounded row window, bounded
    // row ids, no per-row clone of a flood native key.
    if anchor.is_empty()
        || anchor.len() > 128
        || !anchor
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        || anchor.split('.').any(|seg| seg.is_empty())
        || !has_visible_alphanumeric(anchor)
    {
        return None;
    }
    let module = module_for_page(page)?;
    let exact = format!("ext.{module}.{anchor}");
    let prefix = format!("ext.{module}.");
    let header = format!("ext.{module}.__header");
    let segment_matches = |seg: &str| {
        seg.len() == anchor.len()
            && seg
                .chars()
                .zip(anchor.chars())
                .all(|(a, b)| a == b || (matches!(a, '-' | '_') && matches!(b, '-' | '_')))
    };
    let mut header_at = None;
    let mut segment_at = None;
    for (i, id) in row_ids.iter().take(4096).enumerate() {
        if id.len() > MAX_KEY_BYTES {
            continue;
        }
        if *id == exact {
            return Some(i);
        }
        if header_at.is_none() && *id == header {
            header_at = Some(i);
        }
        if segment_at.is_none() {
            if let Some(native) = id.strip_prefix(&prefix) {
                if native.split(['.', '_', '-']).any(segment_matches)
                    || native.replace('-', "_").contains(&anchor.replace('-', "_"))
                {
                    segment_at = Some(i);
                }
            }
        }
    }
    segment_at.or(header_at)
}

pub fn activate_applet(applet_id: &str) -> AppletActivation {
    if !is_slug_identity(applet_id) {
        return AppletActivation::Unavailable("unknown applet (identity refused)".to_string());
    }
    match applets::plan_launch(applet_id, &[]) {
        Ok(plan) => {
            let requires_confirmation = plan.requires_confirmation;
            match plan.kind {
                LaunchKind::SettingsDeepLink { page, anchor, .. } => {
                    match category_for_page(page) {
                        Some(category) => AppletActivation::OpenCategory {
                            category,
                            page,
                            anchor,
                            requires_confirmation,
                        },
                        None => AppletActivation::Unavailable(format!(
                            "Settings page '{page:?}' is not in this panel yet",
                            page = bounded_echo(&page)
                        )),
                    }
                }
                LaunchKind::SiblingBinary { program, args } => {
                    // Executor argv judged before it can run:
                    // a credential-shaped registry argv refuses
                    // whole instead of reaching a launch.
                    let mut argv = vec![program.clone()];
                    argv.extend(args.iter().cloned());
                    if argv_has_credentials(&argv) {
                        AppletActivation::Unavailable("applet launch argv refused".to_string())
                    } else {
                        AppletActivation::LaunchSibling {
                            program,
                            args,
                            requires_confirmation,
                        }
                    }
                }
                LaunchKind::Collection { filter } => AppletActivation::Collection {
                    filter,
                    requires_confirmation,
                },
            }
        }
        Err(e) => AppletActivation::Unavailable(bounded_detail(&e.to_string(), MAX_DETAIL_CHARS)),
    }
}

const APPLET_STATE_KEY: &str = "ext.control_applets.__state";

pub fn load_applet_state(cfg: &Config) -> applets::UserState {
    // Bounded before deserialize: a planted flood state
    // string falls back to defaults, never scanned whole.
    match cfg.get_string(APPLET_STATE_KEY) {
        Some(text) if text.len() <= 64 * 1024 => applets::UserState::deserialize(text),
        _ => applets::UserState::default(),
    }
}

pub fn applet_state_config(state: &applets::UserState) -> Config {
    // A forged over-cap state tightens to defaults rather
    // than serializing an unbounded collection.
    let text = if state.favourites.len() > 24
        || state.recent.len() > 12
        || state.launch_counts.len() > 256
    {
        applets::UserState::default().serialize()
    } else {
        state.serialize()
    };
    let mut cfg = Config::new();
    cfg.set(APPLET_STATE_KEY, ConfigValue::String(text));
    cfg
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn i18n_catalogue_complete_and_distinct() {
        for lang in Lang::ALL {
            for cat in Category::ALL {
                assert!(!category_label(cat, lang).is_empty());
            }
            for key in [
                Chrome::SearchPlaceholder,
                Chrome::NoResults,
                Chrome::Results,
                Chrome::SettingsCount,
                Chrome::StoredOverride,
                Chrome::ControlPanel,
                Chrome::ExportDone,
                Chrome::HistoryTitle,
                Chrome::ApplyToHost,
                Chrome::ApplyDefaultsToHost,
                Chrome::ApplyStartupToHost,
                Chrome::UninstallSelectedApp,
                Chrome::CleanupNow,
            ] {
                assert!(!chrome(key, lang).is_empty());
            }
        }
        // Translations actually differ from English where expected.
        assert_ne!(
            category_label(Category::Display, Lang::Es),
            category_label(Category::Display, Lang::En)
        );
        assert_eq!(Lang::from_id("pt-br"), Lang::Pt);
        assert_eq!(Lang::from_id("ja"), Lang::En);
        assert!(!Lang::has_catalogue("ja"));
        assert!(Lang::has_catalogue("de"));
    }

    #[test]
    fn fold_strips_accents_and_case() {
        assert_eq!(fold("Energía"), "energia");
        assert_eq!(fold("PANTALLA"), "pantalla");
        assert_eq!(fold("Configurações"), "configuracoes");
    }

    fn sample() -> Config {
        let mut c = Config::new();
        c.set("personalization.theme", ConfigValue::String("dark".into()));
        c.set("privacy.agent_token", ConfigValue::String("hunter2".into()));
        c.set("ext.gaming.game_mode", ConfigValue::String("on".into()));
        c
    }

    #[test]
    fn export_redacts_sensitive_values() {
        let text = export_text(&sample());
        assert!(text.starts_with(EXPORT_HEADER));
        assert!(!text.contains("hunter2"));
        assert!(text.contains(REDACTED));
        assert!(text.contains("dark"));
    }

    #[test]
    fn import_preview_and_apply_refuse_sensitive() {
        let current = sample();
        let incoming = "personalization.theme = \"light\"\n\
                        privacy.agent_token = \"evil\"\n\
                        ext.gaming.game_mode = \"on\"\n";
        let preview = import_preview(&current, incoming).unwrap();
        assert_eq!(preview.changed, vec!["personalization.theme"]);
        assert_eq!(preview.refused, vec!["privacy.agent_token"]);
        assert_eq!(preview.unchanged, 1);
        let (applied, _) = import_apply(&current, incoming).unwrap();
        assert_eq!(applied.get_string("personalization.theme"), Some("light"));
        assert_eq!(applied.get_string("privacy.agent_token"), Some("hunter2"));
    }

    #[test]
    fn import_rejects_hostile_files() {
        let current = sample();
        assert!(import_preview(&current, "not toml at all = =").is_err());
        assert!(import_preview(&current, &"x".repeat(MAX_IMPORT_BYTES + 1)).is_err());
        let long_value = format!("a.b = \"{}\"", "y".repeat(MAX_VALUE_CHARS + 1));
        assert!(import_preview(&current, &long_value).is_err());
    }

    #[test]
    fn import_refuses_security_posture_keys() {
        let current = sample();
        let incoming = "accounts.auto_login = true\n\
                        privacy.location = true\n\
                        agent.level = \"full\"\n\
                        accounts.agent.enabled = true\n\
                        accounts.signin.pin = \"1234\"\n\
                        personalization.theme = \"light\"\n";
        let preview = import_preview(&current, incoming).unwrap();
        assert_eq!(preview.changed, vec!["personalization.theme"]);
        assert_eq!(preview.refused.len(), 5);
        let (applied, _) = import_apply(&current, incoming).unwrap();
        assert_eq!(applied.get_bool("accounts.auto_login"), None);
        assert_eq!(applied.get_string("agent.level"), None);
        // Export redacts them too.
        let mut c = sample();
        c.set("agent.level", ConfigValue::String("full".into()));
        assert!(!export_text(&c).contains("full"));
    }

    #[test]
    fn reset_ext_overrides_removes_only_ext() {
        let mut c = sample();
        // Captured before the clear so applet backends can
        // resync exactly the removed keys.
        assert_eq!(ext_override_keys(&c), vec!["ext.gaming.game_mode"]);
        assert_eq!(reset_ext_overrides(&mut c), 1);
        assert!(ext_override_keys(&c).is_empty());
        assert!(c.get_string("ext.gaming.game_mode").is_none());
        assert_eq!(c.get_string("personalization.theme"), Some("dark"));
        assert_eq!(reset_ext_overrides(&mut c), 0);
    }

    #[test]
    fn history_lines_redact_and_parse() {
        let line = history_line(42, "privacy.agent_token", "hunter2");
        assert!(!line.contains("hunter2"));
        assert!(line.contains(REDACTED));
        let text = format!("{line}\ngarbage line\n43\text.gaming.game_mode\ton\n");
        let entries = parse_history(&text);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].id, "ext.gaming.game_mode");
        assert_eq!(entries[1].value, "on");
    }

    #[test]
    fn applet_activation_is_honest() {
        // Every catalogue applet resolves to a plan or an honest
        // refusal; none panics, none invents a target.
        for a in applets::icon_view() {
            match activate_applet(a.id) {
                AppletActivation::OpenCategory { .. } => {}
                AppletActivation::LaunchSibling { program, .. } => {
                    assert!(program.starts_with("crabby-"), "{program}");
                }
                AppletActivation::Collection { .. } => {}
                AppletActivation::Unavailable(why) => assert!(!why.is_empty()),
            }
        }
        assert!(matches!(
            activate_applet("no-such-applet"),
            AppletActivation::Unavailable(_)
        ));
        assert_eq!(category_for_page("display"), Some(Category::Display));
        assert_eq!(category_for_page("nope"), None);
    }

    #[test]
    fn applet_state_round_trips_through_config() {
        let mut state = applets::UserState::default();
        let first = applets::icon_view()[0].id;
        state.record_launch(first).unwrap();
        let cfg = applet_state_config(&state);
        let back = load_applet_state(&cfg);
        assert_eq!(back.recent.front().map(|s| s.as_str()), Some(first));
        // Corrupt persisted state falls back to defaults.
        let mut bad = Config::new();
        bad.set(APPLET_STATE_KEY, ConfigValue::String("junk".into()));
        assert_eq!(load_applet_state(&bad), applets::UserState::default());
    }

    #[test]
    fn leap2_import_refuses_agent_access_and_sensors_anywhere() {
        let current = sample();
        let incoming = "privacy.agent_access = true\n\
                        ext.privacy.location = true\n\
                        ext.accounts.camera = true\n\
                        wifi.passphrase = \"hunter2\"\n\
                        personalization.theme = \"light\"\n";
        let preview = import_preview(&current, incoming).unwrap();
        assert_eq!(preview.changed, vec!["personalization.theme"]);
        assert_eq!(preview.refused.len(), 4);
        let (applied, _) = import_apply(&current, incoming).unwrap();
        assert_eq!(applied.get_bool("privacy.agent_access"), None);
        // Export redacts agent-access posture too.
        let mut c = sample();
        c.set("privacy.agent_access", ConfigValue::Bool(true));
        let text = export_text(&c);
        assert!(text.contains(REDACTED));
        assert!(is_sensitive_key("privacy.agent_access"));
        assert!(is_sensitive_key("ext.foo.microphone"));
    }

    #[test]
    fn leap2_import_semantically_validates_core_keys() {
        let current = sample();
        for hostile in [
            "personalization.theme = \"evil\"",
            "personalization.theme = 42",
            "display.brightness_pct = 99999",
            "display.brightness_pct = -1",
            "display.scale_pct = 103",
            "power.screen_off_min = 65546",
            "power.plan = \"turbo\"",
            "sound.muted = \"yes\"",
            "default_apps.browser = \"../evil\"",
            "default_apps.browser = \"-rf\"",
            "printers.default = \"-oProxyCommand=evil\"",
            "display.resolution = \"1x1\"",
            "display.orientation = \"diagonal\"",
            "time.timezone = \"../../etc/passwd\"",
            "time.language = \"xx\"",
            "appearance.density = \"huge\"",
        ] {
            assert!(
                import_preview(&current, hostile).is_err(),
                "accepted hostile import: {hostile}"
            );
        }
        // Valid core values and unknown ext/explorer keys pass.
        let ok = "personalization.theme = \"dark\"\n\
                  display.brightness_pct = 80\n\
                  display.resolution = \"1920x1080\"\n\
                  time.timezone = \"America/New_York\"\n\
                  ext.gaming.game_mode = \"on\"\n\
                  behavior.double_click_ms = 400\n";
        let preview = import_preview(&current, ok).unwrap();
        assert_eq!(preview.changed.len(), 4);
        assert_eq!(preview.unchanged, 2);
        // Round-trip: our own export of defaults re-imports clean.
        let defaults = crate::settings::Settings::default().to_config();
        assert!(import_preview(&defaults, &export_text(&defaults)).is_ok());
    }

    #[test]
    fn leap2_personalization_applet_opens_personalization() {
        assert_eq!(
            category_for_page("personalization"),
            Some(Category::Personalization)
        );
        assert_eq!(category_for_page("display"), Some(Category::Display));
    }

    #[test]
    fn leap2_history_parse_is_bounded_and_sanitized() {
        let mut text = String::new();
        for i in 0..5000 {
            text.push_str(&format!("{i}\text.gaming.game_mode\ton\n"));
        }
        assert!(parse_history(&text).len() <= MAX_HISTORY_ENTRIES * 4);
        let entries = parse_history("1\tprivacy.agent_token\thunter2\n");
        assert_eq!(entries.len(), 1);
        // Sanitized on parse; redaction still applied by readers.
        assert!(!entries[0].id.contains('\t'));
    }
    #[test]
    fn chunk3_sensitive_key_segment_based() {
        for key in [
            "pin",
            "wifi.pin",
            "wifi_key",
            "network.wifi_key",
            "encryption_key",
            "user_pin",
            "auth",
            "remote.auth",
            "ext.remote.auth",
            "proxy_user",
            "network.proxy.username",
            "family.child.sam.screen_time",
            "ext.family.family.child.sam",
            "api_key",
            "session_key",
        ] {
            assert!(is_sensitive_key(key), "{key} must be sensitive");
        }
        for key in [
            "time.keyboard_layout",
            "author.name",
            "shipping.enabled",
            "network.proxy_url",
            "personalization.theme",
            "display.brightness_pct",
        ] {
            assert!(!is_sensitive_key(key), "{key} must not be sensitive");
        }
        // Proxy URL credentials are sensitive by value.
        assert!(value_has_url_credentials("http://user:pass@proxy:8080"));
        assert!(value_has_url_credentials("socks5://token@proxy:1080"));
        assert!(!value_has_url_credentials("http://proxy:8080"));
        assert!(!value_has_url_credentials("not a url @ all"));
        let current = sample();
        let incoming = "network.proxy_url = \"http://user:pass@proxy:8080\"\n\
                        wifi_key = \"hunter2\"\n\
                        family.child.sam.limit = 60\n\
                        personalization.theme = \"light\"\n";
        let preview = import_preview(&current, incoming).unwrap();
        assert_eq!(preview.changed, vec!["personalization.theme"]);
        assert_eq!(preview.refused.len(), 3);
        let mut c = sample();
        c.set(
            "network.proxy_url",
            ConfigValue::String("http://user:pass@proxy:8080".into()),
        );
        assert!(!export_text(&c).contains("pass@"));
    }

    #[test]
    fn chunk3_ext_values_refuse_control_tab_bidi() {
        let current = sample();
        for hostile in [
            "ext.gaming.mode = \"on\tforged=line\"",
            "ext.gaming.mode = \"on\u{202e}evil\"",
            "ext.gaming.mode = \"on\u{200b}evil\"",
            "personalization.theme = \"dark\u{2066}\"",
        ] {
            assert!(
                import_preview(&current, hostile).is_err(),
                "accepted hostile ext value: {hostile:?}"
            );
        }
        assert!(import_preview(&current, "ext.gaming.mode = \"on\"").is_ok());
    }

    #[test]
    fn chunk3_history_tail_and_sanitize() {
        let mut text = String::new();
        for i in 0..2000 {
            text.push_str(&format!("{i}\text.gaming.game_mode\ton\n"));
        }
        let entries = parse_history(&text);
        assert_eq!(entries.len(), MAX_HISTORY_ENTRIES * 4);
        assert_eq!(entries.first().unwrap().unix_secs, 1200);
        assert_eq!(entries.last().unwrap().unix_secs, 1999);
        let line = history_line(1, "ext.x\u{202e}y", "a\u{200b}b\u{feff}c");
        assert!(!line.contains('\u{202e}'));
        assert!(line.ends_with("\tabc"), "{line:?}");
    }

    #[test]
    fn chunk3_fold_and_picker_partial() {
        assert_eq!(fold("Straße"), "strasse");
        assert_eq!(fold("Œuvre"), "oeuvre");
        assert_eq!(fold("Æsop"), "aesop");
        assert_eq!(fold("Łódź"), "lodz");
        assert_eq!(fold("Đakovo"), "dakovo");
        assert_eq!(fold("Øresund"), "oresund");
        assert_eq!(
            language_picker_label("ja", "Japanese"),
            "Japanese (partial)"
        );
        assert_eq!(language_picker_label("de", "German"), "German");
        assert_eq!(language_picker_label_for_name("Hindi"), "Hindi (partial)");
        assert_eq!(language_picker_label_for_name("Spanish"), "Spanish");
        assert_eq!(language_picker_label_for_name("Klingon"), "Klingon");
    }

    #[test]
    fn chunk3_activation_carries_confirmation_page_anchor() {
        // Credential Manager is not admin but must confirm, and
        // its page/anchor survive activation.
        match activate_applet("credential-manager") {
            AppletActivation::OpenCategory {
                category,
                page,
                anchor,
                requires_confirmation,
            } => {
                assert_eq!(category, Category::Users);
                assert_eq!(page, "accounts");
                assert_eq!(anchor, "credentials");
                assert!(requires_confirmation);
            }
            other => panic!("credential-manager: {other:?}"),
        }
        // Admin sibling launch carries the flag.
        let services = activate_applet("services");
        assert!(services.requires_confirmation(), "{services:?}");
        // Non-admin applet does not.
        assert!(!activate_applet("display").requires_confirmation());
        // Every allowlisted page resolves to a category, and
        // the previously missing three land where the registry
        // hosts them.
        for page in applets::ALLOWED_PAGES {
            assert!(category_for_page(page).is_some(), "page {page}");
        }
        assert_eq!(
            category_for_page("multitasking"),
            Some(Category::Personalization)
        );
        assert_eq!(category_for_page("notifications"), Some(Category::Sound));
        assert_eq!(category_for_page("search"), Some(Category::Startup));
        // Anchor resolution: exact, segment, header fallback.
        let rows: Vec<String> = [
            "display.brightness",
            "ext.notifications.__header",
            "ext.notifications.notifications.dnd",
            "ext.accounts.__header",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(resolve_anchor_row(&rows, "notifications", "icons"), Some(1));
        assert_eq!(
            resolve_anchor_row(&rows, "notifications", "notifications.dnd"),
            Some(2)
        );
        assert_eq!(
            resolve_anchor_row(&rows, "accounts", "credentials"),
            Some(3)
        );
        assert_eq!(resolve_anchor_row(&rows, "nope", "x"), None);
    }

    fn import_roots(tag: &str) -> crate::settings_applet_backends::BackendRoots {
        let base = std::env::temp_dir().join(format!(
            "crabby-import-resync-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        crate::settings_applet_backends::BackendRoots {
            state_dir: base.join("applets"),
            config_home: base.join("config"),
        }
    }

    #[test]
    fn import_resync_plan_groups_affected_applet_modules_only() {
        // Pre-existing override for the same module rides along
        // (full override set, like a confirmed row write), core
        // and non-backend ext keys plan nothing, and sensitive
        // ext keys never plan even if a caller passes them.
        let mut current = Config::new();
        current.set(
            "ext.fonts.fonts.preview",
            ConfigValue::String("Crabby".into()),
        );
        let incoming = "personalization.theme = \"light\"\n\
                        ext.fonts.fonts.show_hidden = \"on\"\n\
                        ext.gaming.game_mode = \"on\"\n\
                        ext.advanced.env.show_system = \"on\"\n";
        let (merged, preview) = import_apply(&current, incoming).unwrap();
        let mut changed = preview.changed.clone();
        changed.push("ext.family.child.name".into());
        changed.push("ext.remote.remote.auth".into());
        let plan = import_applet_resync_plan(&merged, &changed);
        let modules: Vec<&str> = plan.iter().map(|p| p.module.as_str()).collect();
        assert_eq!(modules, vec!["advanced", "fonts"], "{plan:?}");
        let fonts = plan.iter().find(|p| p.module == "fonts").unwrap();
        assert_eq!(fonts.changed_keys, vec!["fonts.show_hidden"]);
        assert!(fonts
            .overrides
            .contains(&("fonts.show_hidden".into(), "on".into())));
        assert!(fonts
            .overrides
            .contains(&("fonts.preview".into(), "Crabby".into())));
        assert!(fonts.stored_only_keys.is_empty());
    }

    #[test]
    fn import_resync_applies_to_backend_state() {
        let roots = import_roots("apply");
        let current = Config::new();
        let (merged, preview) =
            import_apply(&current, "ext.fonts.fonts.show_hidden = \"on\"\n").unwrap();
        let runner = crate::settings_backends::MockRunner::new();
        let outcomes = resync_imported_applets_with(
            &roots,
            &merged,
            &preview.changed,
            &runner,
            crate::settings_personalization::OsKind::Other,
        );
        assert_eq!(outcomes.len(), 1, "{outcomes:?}");
        assert!(outcomes[0].ok, "{outcomes:?}");
        assert_eq!(outcomes[0].module, "fonts");
        let state = std::fs::read_to_string(roots.state_dir.join("fonts.txt")).unwrap();
        assert!(state.contains("fonts.show_hidden=true"), "{state}");
        let _ = std::fs::remove_dir_all(roots.state_dir.parent().unwrap());
    }

    #[test]
    fn import_resync_refuses_corrupt_backend_state() {
        // Fail-closed like reset/clear: corrupt state is never
        // overwritten, and the outcome says so instead of
        // claiming the import applied to the applet.
        let roots = import_roots("corrupt");
        std::fs::create_dir_all(&roots.state_dir).unwrap();
        let state_file = roots.state_dir.join("fonts.txt");
        std::fs::write(&state_file, "fonts.show_hidden=banana\n").unwrap();
        let current = Config::new();
        let (merged, preview) =
            import_apply(&current, "ext.fonts.fonts.show_hidden = \"on\"\n").unwrap();
        let runner = crate::settings_backends::MockRunner::new();
        let outcomes = resync_imported_applets_with(
            &roots,
            &merged,
            &preview.changed,
            &runner,
            crate::settings_personalization::OsKind::Other,
        );
        assert_eq!(outcomes.len(), 1, "{outcomes:?}");
        assert!(!outcomes[0].ok, "{outcomes:?}");
        assert!(outcomes[0].note.contains("resync failed"), "{outcomes:?}");
        assert_eq!(
            std::fs::read_to_string(&state_file).unwrap(),
            "fonts.show_hidden=banana\n"
        );
        let _ = std::fs::remove_dir_all(roots.state_dir.parent().unwrap());
    }

    #[test]
    fn import_resync_no_applet_keys_is_noop_and_unmerged_is_honest() {
        let roots = import_roots("noop");
        let runner = crate::settings_backends::MockRunner::new();
        let os = crate::settings_personalization::OsKind::Other;
        let (merged, preview) =
            import_apply(&Config::new(), "personalization.theme = \"light\"\n").unwrap();
        let outcomes = resync_imported_applets_with(&roots, &merged, &preview.changed, &runner, os);
        assert!(outcomes.is_empty(), "{outcomes:?}");
        assert!(!roots.state_dir.exists());
        // A value the model parser does not accept stays
        // stored-only and the note says so.
        let (merged, preview) =
            import_apply(&Config::new(), "ext.fonts.fonts.nonexistent = \"on\"\n").unwrap();
        let outcomes = resync_imported_applets_with(&roots, &merged, &preview.changed, &runner, os);
        assert_eq!(outcomes.len(), 1, "{outcomes:?}");
        assert!(outcomes[0].note.contains("stored-only"), "{outcomes:?}");
        let _ = std::fs::remove_dir_all(roots.state_dir.parent().unwrap());
    }

    #[test]
    fn import_resync_non_string_and_action_keys_stay_stored_only() {
        // Overrides are strings; an imported bool under an
        // applet module and an action key must not be claimed
        // as backend-applied.
        let roots = import_roots("stored-only");
        let (merged, preview) = import_apply(
            &Config::new(),
            "ext.fonts.fonts.show_hidden = true\n\
             ext.fonts.host.apply = \"requested\"\n",
        )
        .unwrap();
        let plan = import_applet_resync_plan(&merged, &preview.changed);
        assert_eq!(plan.len(), 1, "{plan:?}");
        assert!(plan[0].changed_keys.is_empty(), "{plan:?}");
        assert_eq!(plan[0].stored_only_keys.len(), 2, "{plan:?}");
        let runner = crate::settings_backends::MockRunner::new();
        let outcomes = resync_imported_applets_with(
            &roots,
            &merged,
            &preview.changed,
            &runner,
            crate::settings_personalization::OsKind::Other,
        );
        assert_eq!(outcomes.len(), 1, "{outcomes:?}");
        assert!(outcomes[0].note.contains("stored-only"), "{outcomes:?}");
        assert!(!roots.state_dir.join("fonts.txt").exists());
        let _ = std::fs::remove_dir_all(roots.state_dir.parent().unwrap());
    }

    #[test]
    fn import_resync_runs_host_executor_for_host_applet_modules() {
        let roots = import_roots("host");
        let (merged, preview) =
            import_apply(&Config::new(), "ext.advanced.env.show_system = \"on\"\n").unwrap();
        let runner = crate::settings_backends::MockRunner::new();
        let outcomes = resync_imported_applets_with(
            &roots,
            &merged,
            &preview.changed,
            &runner,
            crate::settings_personalization::OsKind::Other,
        );
        assert_eq!(outcomes.len(), 1, "{outcomes:?}");
        assert!(outcomes[0].ok, "{outcomes:?}");
        assert!(outcomes[0].note.contains("host:"), "{outcomes:?}");
        let state = std::fs::read_to_string(roots.state_dir.join("advanced.txt")).unwrap();
        assert!(state.contains("env.show_system=true"), "{state}");
        let _ = std::fs::remove_dir_all(roots.state_dir.parent().unwrap());
    }

    #[test]
    fn import_system_batch_plan_names_core_and_host_steps_only() {
        // The gap this closes: core keys and host-page ext
        // overrides have no applet backend, so the resync
        // plans nothing for them — the system batch is their
        // only follow-through and previews must name it.
        // Stored-only keys and applet-backend keys plan no
        // batch step.
        let current = Config::new();
        let (merged, preview) = import_apply(
            &current,
            "power.sleep_min = 30\n\
             display.night_light = true\n\
             storage.sense = true\n\
             ext.gaming.gaming.game_mode.enabled = \"on\"\n\
             ext.fonts.fonts.show_hidden = \"on\"\n\
             personalization.theme = \"light\"\n\
             sound.volume_pct = 40\n",
        )
        .unwrap();
        let snap = settings::Snapshot::default();
        let plan = import_system_batch_plan(&snap, &current, &merged, &preview.changed);
        let ids: Vec<&str> = plan.iter().map(|s| s.id).collect();
        assert!(ids.contains(&"power.sleep"), "{plan:?}");
        assert!(ids.contains(&"display.night_light"), "{plan:?}");
        // Core host-surface key and non-applet host page.
        assert!(ids.contains(&"host.storage"), "{plan:?}");
        assert!(ids.contains(&"host.gaming"), "{plan:?}");
        // Round-2 host surface: volume has no precise core
        // plan, so the sound host executor is its follow-through.
        // power.sleep_min has one, so no duplicate host.power.
        assert!(ids.contains(&"host.sound"), "{plan:?}");
        assert!(!ids.contains(&"host.power"), "{plan:?}");
        assert_eq!(ids.len(), 5, "{plan:?}");
        assert!(
            plan.iter()
                .filter(|s| s.id.starts_with("host."))
                .all(|s| s.gated),
            "host surfaces are confirmation-gated: {plan:?}"
        );
        assert!(plan.iter().all(|s| s.unplannable.is_none()), "{plan:?}");
        // Theme-only import: no batch, nothing claimed.
        let (merged, preview) =
            import_apply(&current, "personalization.theme = \"light\"\n").unwrap();
        assert!(import_system_batch_plan(&snap, &current, &merged, &preview.changed).is_empty());
    }

    #[test]
    fn import_system_batch_refuses_corrupt_host_override_fail_closed() {
        // A corrupt gaming override (the resync never sees
        // gaming — no applet backend) must refuse its host
        // surface with zero commands run and report
        // stored-only, never a fake applied.
        use crate::settings_apply_engine::StepOutcome;
        let current = Config::new();
        let (merged, preview) = import_apply(
            &current,
            "ext.gaming.gaming.game_mode.enabled = \"banana\"\n",
        )
        .unwrap();
        let snap = settings::Snapshot::default();
        let runner = crate::settings_backends::MockRunner::new();
        let report =
            run_import_system_batch_with(&runner, &snap, &current, &merged, &preview.changed)
                .unwrap();
        assert_eq!(report.steps.len(), 1, "{report:?}");
        assert_eq!(report.steps[0].id, "host.gaming");
        assert!(
            matches!(report.steps[0].outcome, StepOutcome::StoredOnly { .. }),
            "{report:?}"
        );
        assert!(
            runner.calls().is_empty(),
            "corrupt override ran commands: {:?}",
            runner.calls()
        );
    }

    #[test]
    fn import_system_batch_unplannable_core_row_is_stored_only() {
        // A core value no safe plan can be formed for (here an
        // option-shaped printer name a hand-edited document
        // could carry past import validation) is named in the plan
        // with the reason, stored-only in the report, and
        // nothing runs for it.
        use crate::settings_apply_engine::StepOutcome;
        let current = Config::new();
        let mut merged = Config::new();
        merged.set("printers.default", ConfigValue::String("-evil".into()));
        merged.set("printers.duplex", ConfigValue::Bool(true));
        let changed = vec![
            "printers.default".to_string(),
            "printers.duplex".to_string(),
        ];
        let snap = settings::Snapshot::default();
        let plan = import_system_batch_plan(&snap, &current, &merged, &changed);
        // printers.duplex is unplannable; printers.default has
        // no precise core plan, so the devices host executor is
        // named too (round-2 surface).
        assert_eq!(plan.len(), 2, "{plan:?}");
        assert_eq!(plan[0].id, "printers.duplex");
        assert!(plan[0].unplannable.is_some(), "{plan:?}");
        assert_eq!(plan[1].id, "host.devices");
        assert!(plan[1].gated, "{plan:?}");
        let runner = crate::settings_backends::MockRunner::new();
        let report =
            run_import_system_batch_with(&runner, &snap, &current, &merged, &changed).unwrap();
        assert_eq!(report.steps.len(), 2, "{report:?}");
        assert!(
            matches!(report.steps[0].outcome, StepOutcome::StoredOnly { .. }),
            "{report:?}"
        );
        // The option-shaped printer name must never reach a
        // command line, whatever the host executor decides.
        assert!(
            runner
                .calls()
                .iter()
                .flatten()
                .all(|a| !a.contains("-evil")),
            "{:?}",
            runner.calls()
        );
        // No system keys: empty report, no commands, no claim.
        let calls_before = runner.calls().len();
        let (merged, preview) =
            import_apply(&current, "personalization.theme = \"light\"\n").unwrap();
        let report =
            run_import_system_batch_with(&runner, &snap, &current, &merged, &preview.changed)
                .unwrap();
        assert!(report.steps.is_empty(), "{report:?}");
        assert_eq!(runner.calls().len(), calls_before, "{:?}", runner.calls());
    }

    #[test]
    fn proof4_sensitive_key_spelling_variants() {
        for key in [
            "account.passcode",
            "account.pass_code",
            "sync.accessToken",
            "sync.clientSecret",
            "sync.passwords",
            "sync.tokens",
            "sync.password1",
            "accounts.sign_in",
            "accounts.signIn",
            "network.proxyUser",
        ] {
            assert!(is_sensitive_key(key), "{key} must be sensitive");
        }
        for key in ["keyboard.layout", "author.name", "shipping.method"] {
            assert!(!is_sensitive_key(key), "{key} must stay exportable");
        }
    }

    #[test]
    fn proof4_url_credentials_anywhere_in_value() {
        assert!(value_has_url_credentials(
            "mirror http://example.com then ftp://user:pass@host/x"
        ));
        assert!(value_has_url_credentials("//user:pass@host/x"));
        assert!(!value_has_url_credentials("http://example.com/@user"));
        // Array values cannot smuggle credentials past
        // export/import either.
        let mut c = Config::new();
        c.set(
            "network.mirrors",
            ConfigValue::Array(vec![ConfigValue::String("http://user:pass@host/x".into())]),
        );
        assert!(!export_text(&c).contains("pass@host"));
        let preview = import_preview(
            &Config::new(),
            "network.mirrors = [\"http://user:pass@host/x\"]\n",
        )
        .unwrap();
        assert_eq!(preview.refused, vec!["network.mirrors"]);
        assert!(preview.changed.is_empty());
    }

    #[test]
    fn proof4_history_bidi_id_and_planted_url_redacted() {
        // Sanitising strips the bidi char, turning the id
        // into a sensitive key; the value must be redacted
        // based on the sanitised id too.
        let line = history_line(42, "account.pass\u{200b}word", "hunter2");
        assert!(!line.contains("hunter2"), "{line}");
        let planted = "43\tnetwork.proxy\thttp://user:pass@host/x\n";
        let entries = parse_history(planted);
        assert_eq!(entries[0].value, REDACTED);
    }
}

#[cfg(test)]
mod proof12_tests {
    use super::*;

    #[test]
    fn proof12_sensitive_key_and_url_separator_variants() {
        assert!(
            is_sensitive_key("ext.account/password"),
            "slash-separated password missed"
        );
        assert!(is_sensitive_key("ext account password"));
        assert!(
            value_has_url_credentials("https://user:pass\t@host.example/"),
            "tab in authority laundered credentials"
        );
        assert!(
            value_has_url_credentials("https:\\\\user:pass@host.example/"),
            "backslash authority missed"
        );
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_spoof_holes_closed() {
        for c in [
            '\u{2065}',
            '\u{fff9}',
            '\u{e0041}',
            '\u{fe0f}',
            '\u{180b}',
            '\u{034f}',
        ] {
            assert!(is_bidi_or_zero_width(c), "{c:?} not treated as spoof");
        }
    }
}

#[cfg(test)]
mod proof26_tests {
    use super::*;

    #[test]
    fn proof26_inline_table_in_array_is_validated() {
        let current = Config::new();
        assert!(
            import_preview(&current, "ext.example.items = [{ y = \"a\\u202E b\" }]\n").is_err(),
            "bidi string inside an inline table in an array imported clean"
        );
        assert!(
            import_preview(&current, "ext.example.items = [{ y = nan }]\n").is_err(),
            "non-finite float inside an inline table in an array imported clean"
        );
        let long = format!(
            "ext.example.items = [{{ y = \"{}\" }}]\n",
            "y".repeat(MAX_VALUE_CHARS + 1)
        );
        assert!(
            import_preview(&current, &long).is_err(),
            "overlong string inside an inline table in an array imported clean"
        );
    }
}

#[cfg(test)]
mod chief1111_tests {
    use super::*;

    #[test]
    fn chief1111_parse_history_keeps_newest_tail() {
        let mut text = String::new();
        for i in 0..5000 {
            text.push_str(&format!("{i}\tkey{i}\tvalue{i}\n"));
        }
        let entries = parse_history(&text);
        assert_eq!(entries.len(), MAX_HISTORY_ENTRIES * 4);
        assert_eq!(
            entries[0].id,
            format!("key{}", 5000 - MAX_HISTORY_ENTRIES * 4)
        );
        assert_eq!(entries[entries.len() - 1].id, "key4999");
    }
}

#[cfg(test)]
mod bundle_hardening_tests {
    use super::*;

    fn import_roots(tag: &str) -> crate::settings_applet_backends::BackendRoots {
        let base = std::env::temp_dir().join(format!(
            "crabby-bundle-hardening-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        crate::settings_applet_backends::BackendRoots {
            state_dir: base.join("applets"),
            config_home: base.join("config"),
        }
    }

    #[test]
    fn invisible_class_complete_and_shared() {
        for c in [
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{2800}',
            '\u{e0000}',
            '\u{e0041}',
            '\u{e0100}',
            '\u{e0fff}',
            '\u{2028}',
            '\u{2029}',
            '\u{0600}',
            '\u{06dd}',
            '\u{070f}',
            '\u{0890}',
            '\u{08e2}',
            '\u{2065}',
            '\u{17b4}',
            '\u{180f}',
            '\u{fffc}',
            '\u{110bd}',
            '\u{13430}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{fe0f}',
            '\u{00ad}',
            '\u{061c}',
        ] {
            assert!(is_invisible_char(c), "{c:?}");
            assert!(is_bidi_or_zero_width(c), "{c:?}");
        }
        for c in ['a', ' ', 'é', '⠁'] {
            assert!(!is_invisible_char(c), "{c:?}");
        }
        assert!(TESTING_BACKLOG_OWED.contains("chief/hardware"));
        assert!(TESTING_BACKLOG_OWED.contains("not claimed done"));
    }

    #[test]
    fn credential_name_folded_spellings_and_benign_twins() {
        for key in [
            "password",
            "user_password",
            "userpassword",
            "password_hash",
            "passwords",
            "password1",
            "p4ssw0rd",
            "passw0rd",
            "p@ssword",
            "pa$$word",
            "ｐａｓｓｗｏｒｄ",
            "ⓟassword",
            "pässword",
            "pa\u{301}ssword",
            "pass\u{200b}word",
            "pass\u{115f}word",
            "pass\u{e0041}word",
            "pаssword", // Cyrillic a
            "%70assword",
            "pass%77ord",
            "%2570assword",
            "pass%zzword",
            "&#112;assword",
            "\\u0070assword",
            "api_key",
            "apiKey",
            "apikey",
            "secretkey",
            "masterkey",
            "session_id",
            "sessionid",
            "session",
            "cookie_value",
            "cookie",
            "auth_header",
            "authorization",
            "bearer_token",
            "basic",
            "pwd",
            "user_pwd",
            "pin",
            "user_pin",
            "pass",
            "otp",
            "mfa",
            "2fa",
            "t0ken",
            "s3cret",
            "client_secret",
            "accessToken",
            "private_key",
            "sshkey",
            "verification_code",
            "seed_phrase",
        ] {
            assert!(credential_name(key), "{key} must judge credential");
            assert!(is_sensitive_key(key), "{key} must restrict in config");
        }
        for key in [
            "keyboard",
            "time.keyboard_layout",
            "author",
            "author.name",
            "tokenizer",
            "secretary",
            "passage",
            "passenger",
            "authentic",
            "pinpoint",
            "compass",
            "monkey",
            "barcode",
            "catchphrase",
            "session.timeout",
            "session_timeout_minutes",
            "cookie.banner",
            "cookie.recipe",
            "sticky_keys",
            "accessibility.sticky_keys",
            "filter_keys.enabled",
            "mouse_keys",
            "require_password_on_wake",
            "require-password",
            "password.policy",
            "token.count",
            "auth.method",
            "basic.settings",
            "shipping.method",
            "personalization.theme",
        ] {
            assert!(!credential_name(key), "{key} must stay benign in audit");
        }
        // Config restricts the topic-position stems and the
        // lock-policy flag even though audit prose is exact;
        // the benign topic twins stay importable/exportable.
        for key in [
            "password.policy",
            "token.count",
            "auth.method",
            "accounts.require_password_on_wake",
            "privacy.location",
            "accounts.auto_login",
            "accounts.sign_in",
            "agent.level",
            "family.child.sam.limit",
            "ext.family.child.name",
            "network.proxy_user",
        ] {
            assert!(is_sensitive_key(key), "{key} must restrict in config");
        }
        for key in [
            "session.timeout",
            "cookie.banner",
            "accessibility.sticky_keys",
            "time.keyboard_layout",
            "personalization.theme",
            "network.proxy_url",
        ] {
            assert!(!is_sensitive_key(key), "{key} must stay exportable");
        }
        // Over-budget names fail closed, judged by length.
        assert!(is_sensitive_key(&"a".repeat(MAX_IDENTITY_BYTES + 1)));
        assert!(credential_name(&"a".repeat(MAX_IDENTITY_BYTES + 1)));
    }

    #[test]
    fn url_credentials_encoded_and_padded_spellings() {
        for value in [
            "https://user:pass@host.example/",
            "//user:pass@host.example/",
            "https%3A%2F%2Fuser%3Apass%40host.example/",
            "https://user:pass%40host.example/",
            "https\u{200b}://user:pass@host.example/",
            "\u{115f}//user:pass@host.example/",
            "https:\\\\user:pass@host.example/",
            "mirror http://example.com then ftp://user:pass@host/x",
            "ｈｔｔｐｓ：／／user:pass@host.example/",
        ] {
            assert!(value_has_url_credentials(value), "{value}");
        }
        for value in [
            "https://host.example/",
            "https://host.example/@user",
            "https://host.example:8080/path",
            "passage=west",
            "not a url @ all",
        ] {
            assert!(!value_has_url_credentials(value), "{value}");
        }
        assert!(value_has_url_credentials(&"x".repeat(16 * 1024 + 1)));
    }

    #[test]
    fn export_tightens_credential_shapes_and_round_trips_benign() {
        let mut c = Config::new();
        c.set("personalization.theme", ConfigValue::String("dark".into()));
        c.set("session.timeout", ConfigValue::Integer(30));
        c.set("cookie.banner", ConfigValue::String("shown".into()));
        c.set("note.text", ConfigValue::String("passage=west".into()));
        c.set(
            "note.secret",
            ConfigValue::String("password=hunter2".into()),
        );
        c.set("note.bearer", ConfigValue::String("Bearer hunter2".into()));
        c.set(
            "items.list",
            ConfigValue::Array(vec![ConfigValue::Table(
                [(
                    "password".to_string(),
                    ConfigValue::String("hunter2".into()),
                )]
                .into_iter()
                .collect(),
            )]),
        );
        c.set(
            "note.invisible",
            ConfigValue::String("on\u{115f}off".into()),
        );
        c.set("note.nan", ConfigValue::Float(f64::NAN));
        let text = export_text(&c);
        assert!(!text.contains("hunter2"), "{text}");
        assert!(text.contains("dark"), "{text}");
        assert!(text.contains("passage=west"), "{text}");
        assert!(text.contains("shown"), "{text}");
        // The export reparses through import validation.
        assert!(import_preview(&Config::new(), &text).is_ok(), "{text}");
        // Benign document round-trips byte-exact values.
        let mut benign = Config::new();
        benign.set("personalization.theme", ConfigValue::String("dark".into()));
        benign.set("display.brightness_pct", ConfigValue::Integer(80));
        let exported = export_text(&benign);
        let (applied, preview) = import_apply(&Config::new(), &exported).unwrap();
        assert_eq!(preview.changed.len(), 2);
        assert_eq!(applied.get_string("personalization.theme"), Some("dark"));
        assert_eq!(applied.get_int("display.brightness_pct"), Some(80));
        // A confusable key identity is omitted, never
        // exported into a document import would refuse whole.
        let mut confusable = Config::new();
        confusable.set("note.\u{ff54}heme", ConfigValue::String("dark".into()));
        confusable.set("note.theme", ConfigValue::String("light".into()));
        let text = export_text(&confusable);
        assert!(text.contains("omitted"), "{text}");
        assert!(import_preview(&Config::new(), &text).is_ok(), "{text}");
        // Folded duplicates both tighten, either order.
        for order in [0, 1] {
            let mut dup = Config::new();
            let pair = [("note.Theme", "light"), ("note.theme", "dark")];
            let (first, second) = if order == 0 {
                (pair[0], pair[1])
            } else {
                (pair[1], pair[0])
            };
            dup.set(first.0, ConfigValue::String(first.1.into()));
            dup.set(second.0, ConfigValue::String(second.1.into()));
            let text = export_text(&dup);
            assert!(!text.contains("light"), "{text}");
            assert!(!text.contains("dark"), "{text}");
        }
    }

    #[test]
    fn import_folded_duplicates_collisions_and_conflicts_refuse_both_orders() {
        let current = Config::new();
        for incoming in [
            "note.Theme = \"light\"\nnote.theme = \"dark\"\n",
            "note.theme = \"dark\"\nnote.Theme = \"light\"\n",
            "note.my_key = \"a\"\nnote.my-key = \"b\"\n",
            "note.my-key = \"b\"\nnote.my_key = \"a\"\n",
        ] {
            let preview = import_preview(&current, incoming).unwrap();
            assert!(preview.changed.is_empty(), "{incoming}: {preview:?}");
            assert_eq!(preview.refused.len(), 2, "{incoming}: {preview:?}");
        }
        // Folded respelling of a known core key refuses, never
        // sanitized into the core identity.
        for incoming in [
            "Personalization.Theme = \"dark\"\n",
            "personalization-theme = \"dark\"\n",
            "personalization_theme = \"dark\"\n",
        ] {
            let preview = import_preview(&current, incoming).unwrap();
            assert!(preview.changed.is_empty(), "{incoming}: {preview:?}");
            assert_eq!(preview.refused.len(), 1, "{incoming}: {preview:?}");
        }
        // Folded collision with a different exact current key.
        let mut current = Config::new();
        current.set("note.Theme", ConfigValue::String("light".into()));
        let preview = import_preview(&current, "note.theme = \"dark\"\n").unwrap();
        assert_eq!(preview.refused, vec!["note.theme"]);
        // Prefix conflicts never silently drop stored state.
        let mut current = Config::new();
        current.set("note.child", ConfigValue::String("keep".into()));
        let preview = import_preview(&current, "note = \"flat\"\n").unwrap();
        assert_eq!(preview.refused, vec!["note"]);
        let mut current = Config::new();
        current.set("note", ConfigValue::String("flat".into()));
        let preview = import_preview(&current, "note.child = \"x\"\n").unwrap();
        assert_eq!(preview.refused, vec!["note.child"]);
        // Credential-shaped values and table keys refuse;
        // benign twins land exact.
        let preview = import_preview(
            &Config::new(),
            "note.a = \"password=hunter2\"\n\
             note.b = \"passage=west\"\n\
             note.c = [{ password = \"hunter2\" }]\n\
             session.timeout = 30\n\
             cookie.banner = \"shown\"\n",
        )
        .unwrap();
        assert_eq!(preview.refused.len(), 2, "{preview:?}");
        assert_eq!(preview.changed.len(), 3, "{preview:?}");
        // Invisible material anywhere tombstones the import;
        // malformed lines and exact duplicates too.
        for hostile in [
            "note.a = \"on\u{2800}off\"\n",
            "note.a = \"on\u{e0041}off\"\n",
            "# comment\u{115f}\nnote.a = \"on\"\n",
            "note.a = \"on\"\nnote.a = \"off\"\n",
            "note.a = \"on\"\ngarbage line\n",
            "note.--- = \"on\"\n",
        ] {
            assert!(
                import_preview(&Config::new(), hostile).is_err(),
                "accepted hostile import: {hostile:?}"
            );
        }
        // A leading BOM is the benign twin.
        assert!(import_preview(&Config::new(), "\u{feff}note.a = \"on\"\n").is_ok());
        // Wrong-typed restrictive fields fail closed.
        let preview = import_preview(
            &Config::new(),
            "privacy.location = \"yes\"\naccounts.auto_login = \"yes\"\n",
        )
        .unwrap();
        assert_eq!(preview.refused.len(), 2);
        assert!(preview.changed.is_empty());
    }

    #[test]
    fn history_audit_redaction_and_benign_twins() {
        for (id, value) in [
            ("account.password", "hunter2"),
            ("account.p4ssw0rd", "hunter2"),
            ("account.ｐａｓｓｗｏｒｄ", "hunter2"),
            ("session.id", "hunter2"),
            ("family.child.sam.name", "sam"),
            ("ext.family.child.name", "sam"),
            ("!!!", "hunter2"),
            ("\u{200b}\u{115f}", "hunter2"),
        ] {
            let line = history_line(1, id, value);
            assert!(!line.contains("hunter2"), "{id}: {line}");
            assert!(!line.contains("\tsam"), "{id}: {line}");
        }
        for value in [
            "password=hunter2",
            "pass word = hunter2",
            "p4ssw0rd=hunter2",
            "%70assword=hunter2",
            "password%zzhunter2",
            "Bearer hunter2",
            "Basic hunter2",
            "Authorization: Basic hunter2",
            "https://user:pass@host.example/",
            "token = correct horse battery",
        ] {
            let line = history_line(1, "note.text", value);
            assert!(!line.contains("hunter2"), "{value}: {line}");
            assert!(!line.contains("correct"), "{value}: {line}");
        }
        for (id, value) in [
            ("session.timeout", "30"),
            ("cookie.banner", "shown"),
            ("note.text", "passage=west"),
            ("note.text", "session timeout"),
            ("note.text", "cookie banner shown"),
            ("accounts.require_password_on_wake", "true"),
            ("note.text", "require-password=true"),
            ("time.keyboard_layout", "us"),
            ("author.name", "west"),
            ("note.text", "tokenizer=fast"),
            ("note.text", "secretary=west"),
            ("privacy.location", "true"),
            ("accessibility.sticky_keys", "true"),
        ] {
            let line = history_line(1, id, value);
            assert!(
                line.ends_with(&format!("\t{value}")),
                "{id} {value}: {line}"
            );
        }
        // Planted log lines judge on the raw id/value.
        let entries = parse_history(
            "1\taccount.pass\u{200b}word\thunter2\n\
             2\tnote.text\tpassword=hunter2\n\
             3\tsession.timeout\t30\n\
             4\t!!!\thunter2\n",
        );
        assert_eq!(entries.len(), 3, "{entries:?}");
        assert!(entries.iter().all(|e| !e.value.contains("hunter2")));
        assert_eq!(entries[2].value, "30");
        // Flood fields render bounded with length and hash;
        // distinct floods stay distinct.
        let a = history_line(1, "note.text", &"x".repeat(5000));
        let b = history_line(1, "note.text", &format!("{}y", "x".repeat(4999)));
        assert!(a.len() < 400, "{}", a.len());
        assert_ne!(a, b);
        // Debug is audit echo too.
        let entry = HistoryEntry {
            unix_secs: 1,
            id: "account.password".into(),
            value: "hunter2".into(),
        };
        assert!(!format!("{entry:?}").contains("hunter2"));
    }

    #[test]
    fn identity_lookups_never_match_confusable_or_flood() {
        assert_eq!(Lang::from_id("es"), Lang::Es);
        assert_eq!(Lang::from_id("ES-mx"), Lang::Es);
        assert_eq!(Lang::from_id("ｅｓ"), Lang::En);
        assert_eq!(Lang::from_id("e\u{200b}s"), Lang::En);
        assert_eq!(Lang::from_id(&"e".repeat(5000)), Lang::En);
        assert!(!Lang::has_catalogue("ｅｓ"));
        assert!(Lang::has_catalogue("de"));
        assert_eq!(language_picker_label_for_name("Spanish"), "Spanish");
        assert_eq!(language_picker_label_for_name("Hindi"), "Hindi (partial)");
        assert!(language_picker_label_for_name(&"x".repeat(5000)).len() < 120);
        assert_eq!(category_for_page("display"), Some(Category::Display));
        assert_eq!(category_for_page("ｄisplay"), None);
        assert_eq!(category_for_page("display\u{200b}"), None);
        assert_eq!(category_for_page(&"d".repeat(5000)), None);
        assert_eq!(
            module_for_page("privacy-security"),
            Some("privacy_security")
        );
        assert_eq!(module_for_page("privacy\u{115f}-security"), None);
        assert!(matches!(
            activate_applet("credential-manager"),
            AppletActivation::OpenCategory { .. }
        ));
        for hostile in ["credential\u{200b}-manager", "ｃredential-manager", "!!!"] {
            assert!(
                matches!(activate_applet(hostile), AppletActivation::Unavailable(_)),
                "{hostile}"
            );
        }
        let flood = activate_applet(&"x".repeat(5000));
        assert!(format!("{flood:?}").len() < 200);
        // Anchor resolution bounded and exact.
        let rows: Vec<String> = (0..5000).map(|i| format!("ext.fonts.row{i}")).collect();
        assert_eq!(resolve_anchor_row(&rows, "fonts", "row4999"), None);
        assert_eq!(resolve_anchor_row(&rows, "fonts", "row3"), Some(3));
        assert_eq!(resolve_anchor_row(&rows, "fonts", "row\u{200b}3"), None);
        // Fold floods stay distinct and bounded.
        let a = fold(&"x".repeat(5000));
        let b = fold(&format!("{}y", "x".repeat(4999)));
        assert_ne!(a, b);
        assert!(a.len() < 4200);
    }

    #[test]
    fn executor_prejudgement_refuses_credential_and_flood() {
        // Resync plan excludes credential overrides; the
        // backend state file never sees them.
        let roots = import_roots("credential");
        let mut merged = Config::new();
        merged.set(
            "ext.fonts.fonts.show_hidden",
            ConfigValue::String("password=hunter2".into()),
        );
        merged.set(
            "ext.fonts.fonts.preview",
            ConfigValue::String("Crabby".into()),
        );
        let changed = vec!["ext.fonts.fonts.show_hidden".to_string()];
        let plan = import_applet_resync_plan(&merged, &changed);
        assert_eq!(plan.len(), 1, "{plan:?}");
        assert!(plan[0].changed_keys.is_empty(), "{plan:?}");
        assert!(plan[0]
            .overrides
            .iter()
            .all(|(_, v)| !v.contains("hunter2")));
        assert!(!format!("{plan:?}").contains("hunter2"));
        let runner = crate::settings_backends::MockRunner::new();
        let outcomes = resync_imported_applets_with(
            &roots,
            &merged,
            &changed,
            &runner,
            crate::settings_personalization::OsKind::Other,
        );
        assert!(outcomes.iter().all(|o| !o.note.contains("hunter2")));
        assert!(runner.calls().is_empty());
        let _ = std::fs::remove_dir_all(roots.state_dir.parent().unwrap());
        // Flood changed vec refuses whole, runner sees nothing.
        let flood: Vec<String> = (0..MAX_CHANGED_KEYS + 1)
            .map(|i| format!("ext.fonts.row{i}"))
            .collect();
        let plan = import_applet_resync_plan(&merged, &flood);
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].module, "import");
        let outcomes = resync_imported_applets_with(
            &roots,
            &merged,
            &flood,
            &runner,
            crate::settings_personalization::OsKind::Other,
        );
        assert_eq!(outcomes.len(), 1);
        assert!(!outcomes[0].ok);
        assert!(runner.calls().is_empty());
        // System batch: credential value refuses whole.
        let snap = settings::Snapshot::default();
        let mut merged = Config::new();
        merged.set(
            "ext.gaming.gaming.game_mode.enabled",
            ConfigValue::String("password=hunter2".into()),
        );
        let changed = vec!["ext.gaming.gaming.game_mode.enabled".to_string()];
        let plan = import_system_batch_plan(&snap, &Config::new(), &merged, &changed);
        assert_eq!(plan.len(), 1, "{plan:?}");
        assert!(plan[0].unplannable.is_some());
        let report =
            run_import_system_batch_with(&runner, &snap, &Config::new(), &merged, &changed)
                .unwrap();
        assert_eq!(report.steps.len(), 1);
        assert!(matches!(
            report.steps[0].outcome,
            crate::settings_apply_engine::StepOutcome::StoredOnly { .. }
        ));
        assert!(runner.calls().is_empty());
        // Argv judgement category.
        assert!(argv_has_credentials(&[
            "crabby-x".into(),
            "--password".into(),
            "hunter2".into()
        ]));
        assert!(argv_has_credentials(&["Bearer".into(), "hunter2".into()]));
        assert!(!argv_has_credentials(&[
            "crabby-x".into(),
            "--keyboard".into(),
            "us".into()
        ]));
        // Forged struct Debug stays bounded and redacted.
        let preview = ImportPreview {
            changed: vec!["x".repeat(5000)],
            unchanged: 0,
            refused: vec!["account.password".into()],
        };
        assert!(format!("{preview:?}").len() < 300);
        let activation = AppletActivation::LaunchSibling {
            program: "crabby-x".into(),
            args: vec!["--password".into(), "hunter2".into()],
            requires_confirmation: true,
        };
        assert!(!format!("{activation:?}").contains("hunter2"));
    }

    #[test]
    fn applet_state_bounded_and_tightened() {
        let mut cfg = Config::new();
        cfg.set(
            APPLET_STATE_KEY,
            ConfigValue::String("x".repeat(64 * 1024 + 1)),
        );
        assert_eq!(load_applet_state(&cfg), applets::UserState::default());
        let mut state = applets::UserState::default();
        for i in 0..25 {
            state.favourites.insert(format!("applet-{i}"));
        }
        let cfg = applet_state_config(&state);
        assert_eq!(load_applet_state(&cfg), applets::UserState::default());
    }
}

#[cfg(test)]
mod bundle_residual_tests {
    use super::*;

    fn import_line(key: &str, value: &str) -> String {
        format!(
            "{key} = \"{}\"\n",
            value.replace('\\', "\\\\").replace('"', "\\\"")
        )
    }

    fn export_with(value: &str) -> String {
        let mut cfg = Config::new();
        cfg.set("note.text", ConfigValue::String(value.into()));
        export_text(&cfg)
    }

    #[test]
    fn bounded_render_sinks_redact_and_benign_exact() {
        assert_eq!(bounded_echo("password=hunter2zz"), "password=[redacted]");
        // A marker past the render cap must not let the
        // secret fragment inside the cap render exact.
        let padded = format!("{} password=hunter2zz", "x".repeat(20));
        assert!(!bounded_echo(&padded).contains("password=hu"));
        assert!(!bounded_echo(&padded).contains("hunter2zz"));
        for benign in [
            "keyboard",
            "author",
            "tokenizer",
            "secretary",
            "passage=west",
            "session timeout",
            "cookie banner",
            "require-password=true",
            "password policy",
            "account.password",
            "session.timeout",
            "cookie.banner",
            "sticky_keys",
            "passage@west",
            "keyboard#layout",
        ] {
            assert_eq!(bounded_echo(benign), benign, "benign echo {benign}");
        }
        // History id sinks: line, planted parse, Debug.
        let line = history_line(1, "password=hunter2zz", "west");
        assert!(!line.contains("hunter2zz"), "{line}");
        let entries = parse_history("1\tpassword=hunter2zz\twest\n");
        assert_eq!(entries.len(), 1);
        assert!(!entries[0].id.contains("hunter2zz"), "{entries:?}");
        let entry = HistoryEntry {
            unix_secs: 1,
            id: "password=hunter2zz".into(),
            value: "west".into(),
        };
        assert!(!format!("{entry:?}").contains("hunter2zz"));
        // Forged preview/resync/outcome keys and modules, in
        // both orders; the identity key alone stays exact.
        for changed in [
            vec!["note.text".to_string(), "password=hunter2zz".to_string()],
            vec!["password=hunter2zz".to_string(), "note.text".to_string()],
        ] {
            let preview = ImportPreview {
                changed,
                unchanged: 0,
                refused: vec!["account.password".into()],
            };
            let shown = format!("{preview:?}");
            assert!(!shown.contains("hunter2zz"), "{shown}");
            assert!(shown.contains("account.password"), "{shown}");
        }
        let resync = ImportAppletResync {
            module: "password=hunter2zz".into(),
            changed_keys: vec!["password=hunter2zz".into()],
            stored_only_keys: vec!["token=hunter2zz".into()],
            overrides: vec![("password=hunter2zz".into(), "west".into())],
        };
        assert!(!format!("{resync:?}").contains("hunter2zz"));
        let outcome = ImportResyncOutcome {
            module: "password=hunter2zz".into(),
            ok: true,
            note: "stored-only: token=hunter2zz".into(),
        };
        assert!(!format!("{outcome:?}").contains("hunter2zz"));
        let activation = AppletActivation::LaunchSibling {
            program: "password=hunter2zz".into(),
            args: vec!["west".into()],
            requires_confirmation: false,
        };
        assert!(!format!("{activation:?}").contains("hunter2zz"));
        // Language picker label sink.
        let label = language_picker_label("ja", "password=hunter2zz");
        assert!(!label.contains("hunter2zz"), "{label}");
        assert!(label.contains("(partial)"), "{label}");
        assert!(!language_picker_label_for_name("password=hunter2zz").contains("hunter2zz"));
        // Overflow hash is over redacted material: secrets
        // differing only in the tail collide, benign tails
        // stay distinct.
        let a = format!("{} password=hunter2zz", "x".repeat(500));
        let b = format!("{} password=correctzz", "x".repeat(500));
        assert_eq!(bounded_render(&a, 64), bounded_render(&b, 64));
        let c = format!("{} west", "x".repeat(500));
        let d = format!("{} east", "x".repeat(500));
        assert_ne!(bounded_render(&c, 64), bounded_render(&d, 64));
    }

    #[test]
    fn userinfo_token_long_and_backslash_spellings() {
        for shape in [
            "https://hunter2zz@host.example/",
            "https:\\hunter2zz@host.example",
            "https:\\\\hunter2zz@host.example",
            "https:/\\hunter2zz@host.example",
            "https:\\/hunter2zz@host.example",
            "//hunter2zz@host.example/",
            "\\\\hunter2zz@host.example",
            "/hunter2zz@host.example",
        ] {
            assert!(value_has_url_credentials(shape), "{shape}");
            assert!(!bounded_echo(shape).contains("hunter2zz"), "{shape}");
            assert!(
                !history_line(1, "note.text", shape).contains("hunter2zz"),
                "{shape}"
            );
            assert!(
                !history_line(1, shape, "west").contains("hunter2zz"),
                "{shape}"
            );
            assert!(!export_with(shape).contains("hunter2zz"), "{shape}");
            let preview = import_preview(&Config::new(), &import_line("note.text", shape)).unwrap();
            assert_eq!(preview.refused, vec!["note.text"], "{shape}");
            assert!(preview.changed.is_empty(), "{shape}");
        }
        // Both orders on import and export.
        let hostile = "https:\\hunter2zz@host.example";
        for text in [
            format!(
                "{}{}",
                import_line("note.a", "west"),
                import_line("note.b", hostile)
            ),
            format!(
                "{}{}",
                import_line("note.b", hostile),
                import_line("note.a", "west")
            ),
        ] {
            let preview = import_preview(&Config::new(), &text).unwrap();
            assert_eq!(preview.changed, vec!["note.a"]);
            assert_eq!(preview.refused, vec!["note.b"]);
        }
        // Long userinfo straddling the detail window: no
        // token fragment renders at any cap.
        let token = format!("hunter2zz{}", "x".repeat(2000));
        let long = format!("https://{token}@host.example/");
        for shown in [
            bounded_detail(&long, 256),
            bounded_echo(&long),
            history_line(1, "note.text", &long),
            history_line(1, &long, "west"),
        ] {
            assert!(!shown.contains("hunter2zz"), "{shown}");
            assert!(!shown.contains("xxxxxxxx"), "{shown}");
        }
        let anonymous = format!("https://{}@host.example/", "a".repeat(2000));
        let shown = bounded_detail(&anonymous, 256);
        assert!(shown.starts_with("https://[redacted]"), "{shown}");
        assert!(!shown.contains("aaaaaaaa"), "{shown}");
        // Confusable scheme spelling, same straddle.
        let confusable =
            format!("https://{}@host.example/", "a".repeat(2000)).replacen('h', "\u{04bb}", 1);
        let shown = bounded_detail(&confusable, 256);
        assert!(!shown.contains("aaaaaaaa"), "{shown}");
        // Visible-at-sign straddle: a short user, then a long
        // secret whose closing at-sign sits past the judged
        // window. The fragment after the visible at-sign is
        // still userinfo in the full text, so every sink
        // fails closed whole instead of rendering it.
        let secret = format!("hunter2zz{}", "x".repeat(2000));
        for shape in [
            format!("https://u@{secret}@host.example/"),
            format!("https:\\u@{secret}@host.example"),
            format!("https:\\\\u@{secret}@host.example"),
            format!("//u@{secret}@host.example/"),
            format!("\\\\u@{secret}@host.example"),
            format!("https%3A%2F%2Fu%40{secret}%40host.example%2F"),
            format!("https&#58;&#47;&#47;u&#64;{secret}&#64;host.example"),
        ] {
            for shown in [
                bounded_echo(&shape),
                bounded_detail(&shape, 256),
                bounded_render(&shape, 64),
                history_line(1, "note.text", &shape),
                history_line(1, &shape, "west"),
                format!(
                    "{:?}",
                    HistoryEntry {
                        unix_secs: 1,
                        id: shape.clone(),
                        value: "west".into(),
                    }
                ),
                format!(
                    "{:?}",
                    HistoryEntry {
                        unix_secs: 1,
                        id: "note.text".into(),
                        value: shape.clone(),
                    }
                ),
                export_with(&shape),
            ] {
                assert!(!shown.contains("hunter2zz"), "{shape} -> {shown}");
                assert!(!shown.contains("xxxxxxxx"), "{shape} -> {shown}");
            }
            let preview =
                import_preview(&Config::new(), &import_line("note.text", &shape)).unwrap();
            assert_eq!(preview.refused, vec!["note.text"], "{shape}");
            assert!(preview.changed.is_empty(), "{shape}");
        }
        // Authority terminators are one category: comma,
        // semicolon, closing paren/bracket/brace, and
        // apostrophe are valid inside userinfo and never
        // end the authority, short or straddling the
        // window, and a literal marker inside the
        // authority shields nothing after it. Display,
        // contains, history, export, and import share the
        // judgement.
        let mut sep_shapes: Vec<String> = Vec::new();
        for sep in [',', ';', ')', ']', '}', '\''] {
            sep_shapes.push(format!("https://user:hunter{sep}2zz@host.example/"));
            sep_shapes.push(format!("https://u@hunter{sep}2zz@host.example/"));
            sep_shapes.push(format!(
                "https://u@hunter{sep}2zz{}@host.example/",
                "x".repeat(2000)
            ));
        }
        sep_shapes.push("https://u@[redacted]hunter2zz@host.example/".into());
        sep_shapes.push("https://[redacted][redacted]hunter2zz@host.example/".into());
        sep_shapes.push("https://[redacted]hunter2zz@host.example/".into());
        for shape in &sep_shapes {
            assert!(value_has_url_credentials(shape), "{shape:.60}");
            assert!(value_has_credential_shape(shape), "{shape:.60}");
            for shown in [
                bounded_echo(shape),
                bounded_detail(shape, 256),
                bounded_render(shape, 64),
                history_line(1, "note.text", shape),
                history_line(1, shape, "west"),
                format!(
                    "{:?}",
                    HistoryEntry {
                        unix_secs: 1,
                        id: shape.clone(),
                        value: "west".into(),
                    }
                ),
                format!(
                    "{:?}",
                    HistoryEntry {
                        unix_secs: 1,
                        id: "note.text".into(),
                        value: shape.clone(),
                    }
                ),
                export_with(shape),
            ] {
                assert!(!shown.contains("hunter"), "{shape:.60} -> {shown}");
                assert!(!shown.contains("xxxxxxxx"), "{shape:.60} -> {shown}");
            }
            let preview = import_preview(&Config::new(), &import_line("note.text", shape)).unwrap();
            assert_eq!(preview.refused, vec!["note.text"], "{shape:.60}");
            assert!(preview.changed.is_empty(), "{shape:.60}");
        }
        assert!(
            bounded_echo("https://user:hunter,2zz@host.example/path")
                .starts_with("https://[redacted]@host.example/"),
            "terminated authority keeps its host"
        );
        // Benign prose around a bare host and an IPv6
        // literal stay byte-exact and judge clean.
        for benign in [
            "(https://host.example)",
            "https://host.example, keyboard",
            "https://[::1]/path",
            "https://[::1]",
        ] {
            assert_eq!(bounded_echo(benign), benign, "{benign}");
            assert!(!value_has_url_credentials(benign), "{benign}");
            assert!(!value_has_credential_shape(benign), "{benign}");
        }
        // A terminated authority keeps its host: the visible
        // at-sign plus a slash inside the window is judged
        // userinfo, not an unterminated straddle.
        let terminated = format!("https://u@host.example/{}", "a".repeat(2000));
        let shown = bounded_detail(&terminated, 256);
        assert!(shown.contains("[redacted]@host.example"), "{shown}");
        // Benign twins: bare host, path `@`, long terminated
        // authority with a long path.
        assert_eq!(
            bounded_echo("https://host.example/@user"),
            "https://host.example/@user"
        );
        assert!(!value_has_url_credentials("https://host.example/"));
        let long_path = format!("https://host.example/{}", "a".repeat(2000));
        assert!(bounded_detail(&long_path, 256).contains("host.example"));
        let shown = bounded_echo(&long_path);
        assert!(shown.contains("host.example"), "{shown}");
        assert!(!shown.contains("[redacted]"), "{shown}");
    }

    #[test]
    fn glued_separator_assignments_judge_like_equals() {
        for shape in [
            "password@hunter2zz",
            "password#hunter2zz",
            "password|hunter2zz",
            "password~hunter2zz",
            "password\\hunter2zz",
            "account.password@hunter2zz",
            "p@ssword=hunter2zz",
            "p@ssword@hunter2zz",
        ] {
            assert!(value_has_credential_shape(shape), "{shape}");
            assert!(!bounded_echo(shape).contains("hunter2zz"), "{shape}");
            assert!(
                !history_line(1, "note.text", shape).contains("hunter2zz"),
                "{shape}"
            );
            assert!(
                !history_line(1, shape, "west").contains("hunter2zz"),
                "{shape}"
            );
            assert!(!export_with(shape).contains("hunter2zz"), "{shape}");
            let preview = import_preview(&Config::new(), &import_line("note.text", shape)).unwrap();
            assert_eq!(preview.refused, vec!["note.text"], "{shape}");
            assert!(argv_has_credentials(&[shape.to_string()]), "{shape}");
        }
        // Both orders on import.
        for text in [
            format!(
                "{}{}",
                import_line("note.a", "west"),
                import_line("note.b", "password@hunter2zz")
            ),
            format!(
                "{}{}",
                import_line("note.b", "password@hunter2zz"),
                import_line("note.a", "west")
            ),
        ] {
            let preview = import_preview(&Config::new(), &text).unwrap();
            assert_eq!(preview.changed, vec!["note.a"]);
            assert_eq!(preview.refused, vec!["note.b"]);
        }
        for benign in [
            "passage@west",
            "keyboard#layout",
            "session@timeout",
            "cookie@banner",
            "require-password@true",
            "author@west",
            "tokenizer@fast",
            "secretary@west",
        ] {
            assert_eq!(bounded_echo(benign), benign, "benign glued {benign}");
            assert!(!value_has_credential_shape(benign), "{benign}");
        }
        // Benign config twins stay exportable.
        let mut cfg = Config::new();
        cfg.set("accessibility.sticky_keys", ConfigValue::Bool(true));
        cfg.set("session.timeout", ConfigValue::Integer(30));
        cfg.set("cookie.banner", ConfigValue::String("shown".into()));
        let text = export_text(&cfg);
        assert!(text.contains("sticky_keys"), "{text}");
        assert!(text.contains("timeout"), "{text}");
        assert!(text.contains("shown"), "{text}");
        assert!(import_preview(&Config::new(), &text).is_ok(), "{text}");
    }

    #[test]
    fn joiner_userinfo_and_glued_separators_share_one_judgement() {
        for joiner in [
            "\u{200b}", "\u{200c}", "\u{200d}", "\u{2060}", "\u{feff}", "\u{00ad}", "\u{202a}",
            "\u{0001}", "\u{007f}", "\u{034f}", "\u{fe0f}", "\t", "\n", "\r", "\u{000b}",
            "\u{000c}", "\u{0085}", "\u{2028}", "\u{2029}", "\u{00a0}", "\u{1680}", "\u{2000}",
            "\u{2007}", "\u{200a}", "\u{202f}", "\u{205f}", "\u{3000}", "\u{180f}", "\u{fffc}",
        ] {
            for shape in [
                format!("https://user:hunter{joiner}2zz@host.example/"),
                format!(
                    "https://u@hunter{joiner}2zz{}@host.example/",
                    "x".repeat(2000)
                ),
            ] {
                for shown in [
                    bounded_echo(&shape),
                    bounded_render(&shape, 64),
                    bounded_detail(&shape, 256),
                    history_line(1, "note.text", &shape),
                    history_line(1, &shape, "west"),
                ] {
                    assert!(!shown.contains("hunter"), "{shape:.60} -> {shown}");
                    assert!(!shown.contains("xxxxxxxx"), "{shape:.60} -> {shown}");
                }
                assert!(value_has_url_credentials(&shape), "{shape:.60}");
                assert!(value_has_credential_shape(&shape), "{shape:.60}");
                assert!(!export_with(&shape).contains("hunter"), "{shape:.60}");
            }
        }
        for shape in [
            "https://user:hunter%092zz@host.example/",
            "https://user:hunter%0a2zz@host.example/",
            "https://user:hunter&#9;2zz@host.example/",
            "https://user:hunter&#x200b;2zz@host.example/",
            "https://user:hunter&Tab;2zz@host.example/",
            "https://user:hunter\\u200b2zz@host.example/",
            "https://user:hunter\\u00092zz@host.example/",
            "https:\u{200b}\\hunter2zz@host.example/",
            "https:\\u{200b}hunter2zz@host.example/",
            "https:\t\\hunter2zz@host.example/",
        ] {
            assert!(!bounded_echo(shape).contains("hunter"), "{shape}");
            assert!(!bounded_detail(shape, 256).contains("hunter"), "{shape}");
            assert!(value_has_url_credentials(shape), "{shape}");
            assert!(value_has_credential_shape(shape), "{shape}");
        }
        for sep in ['@', '#', '|', '~', '\\', '$', '!', '&', '%', '+'] {
            let shape = format!("password{sep}hunter2zz");
            assert!(!bounded_echo(&shape).contains("hunter"), "{shape}");
            assert!(!bounded_detail(&shape, 256).contains("hunter"), "{shape}");
            assert!(value_has_credential_shape(&shape), "{shape}");
            assert!(argv_has_credentials(&[shape.clone()]), "{shape}");
            let long = format!("password{sep}hunter2zz{}", "x".repeat(2000));
            assert!(!bounded_echo(&long).contains("hunter"), "{shape} long");
        }
        for benign in [
            "keyboard#layout",
            "passage@west",
            "session@timeout",
            "cookie@banner",
            "password~policy",
            "require-password@true",
            "https://host.example/path",
            "pa$$word=hunter2zz",
        ] {
            if benign.contains("hunter") {
                assert!(!bounded_echo(benign).contains("hunter"), "{benign:?}");
            } else {
                assert_eq!(bounded_echo(benign), benign, "{benign:?}");
                assert!(!value_has_credential_shape(benign), "{benign:?}");
            }
        }
        assert!(!bounded_echo("bearer\thunter2zz").contains("hunter"));
        assert!(!bounded_echo("password\u{200b}hunter2zz").contains("hunter"));
        for shape in [
            "password&excl;hunter2zz",
            "password&unknown;hunter2zz",
            "bearer&unknown;hunter2zz",
            "password\u{180f}hunter2zz",
            "bearer\u{fffc}hunter2zz",
            "bea\u{200b}rer hunter2zz",
            "password\u{00a0}hunter2zz",
        ] {
            assert!(!bounded_echo(shape).contains("hunter"), "{shape}");
            assert!(!bounded_detail(shape, 256).contains("hunter"), "{shape}");
            assert!(value_has_credential_shape(shape), "{shape}");
            assert!(
                !history_line(1, "note.text", shape).contains("hunter"),
                "{shape}"
            );
            assert!(!export_with(shape).contains("hunter"), "{shape}");
        }
        assert_eq!(bounded_echo("passage&excl;west"), "passage&excl;west");
        assert!(!value_has_credential_shape("passage&excl;west"));
        // An entity in credential position fails closed
        // whatever character it decodes to: decoding must
        // not launder a separator outside the glued set
        // into a shield. Short and cap-straddling, named,
        // numeric, and percent spellings, key and marker.
        for entity in [
            "&ast;", "&quest;", "&Hat;", "&grave;", "&semi;", "&lpar;", "&rpar;", "&lsqb;",
            "&rsqb;", "&lcub;", "&rcub;", "&period;", "&comma;", "&sol;", "&apos;", "&quot;",
            "&lt;", "&gt;", "&hyphen;", "&lowbar;", "&#42;", "&#47;", "&#39;", "%2A", "%2F", "%5E",
        ] {
            for shape in [
                format!("password{entity}hunter2zz"),
                format!("bearer{entity}hunter2zz"),
                format!("token{entity}hunter2zz{}", "x".repeat(2000)),
            ] {
                assert!(!bounded_echo(&shape).contains("hunter"), "{shape:.60}");
                assert!(
                    !bounded_detail(&shape, 256).contains("hunter"),
                    "{shape:.60}"
                );
                assert!(value_has_credential_shape(&shape), "{shape:.60}");
                assert!(
                    !history_line(1, "note.text", &shape).contains("hunter"),
                    "{shape:.60}"
                );
                assert!(!export_with(&shape).contains("hunter"), "{shape:.60}");
                assert!(argv_has_credentials(&[shape.clone()]), "{shape:.60}");
            }
        }
        let long_joiner = format!("token\u{200b}hunter2zz{}", "x".repeat(2000));
        assert!(!bounded_echo(&long_joiner).contains("hunter"));
        assert!(value_has_credential_shape(&long_joiner));
        for benign in [
            "passage&ast;west",
            "keyboard&sol;layout",
            "password&ast;policy",
            "require-password&ast;true",
        ] {
            assert_eq!(bounded_echo(benign), benign, "{benign:?}");
            assert!(!value_has_credential_shape(benign), "{benign:?}");
        }
        for benign in ["keyboard\u{00a0}author", "password\u{00a0}policy"] {
            assert!(!value_has_credential_shape(benign), "{benign:?}");
        }
        // Folded credential position: double/chained encoded
        // separators, two encoded separators, joiner-split,
        // leet, and accented keys/markers fail closed however
        // encoded, short and cap-straddling.
        for shape in [
            "password&amp;ast;hunter2zz".to_string(),
            "password&#38;#42;hunter2zz".to_string(),
            "password&amp;#42;hunter2zz".to_string(),
            "bearer&amp;ast;hunter2zz".to_string(),
            "password&ast;&ast;hunter2zz".to_string(),
            "bearer&ast;&ast;hunter2zz".to_string(),
            "password&lpar;&rpar;hunter2zz".to_string(),
            "pass\u{200b}word&ast;hunter2zz".to_string(),
            "pass\u{00a0}word&ast;hunter2zz".to_string(),
            "bea\u{200b}rer&ast;hunter2zz".to_string(),
            "pa$$word&ast;hunter2zz".to_string(),
            "p@ssword&ast;hunter2zz".to_string(),
            "p\u{00e4}ssword*hunter2zz".to_string(),
            "passw\u{00f6}rd*hunter2zz".to_string(),
            "p\u{00e4}ssword&ast;hunter2zz".to_string(),
            format!("token&amp;sol;hunter2zz{}", "x".repeat(2000)),
            format!("token&lpar;&rpar;hunter2zz{}", "x".repeat(2000)),
            format!("bea{}rer&ast;hunter2zz{}", '\u{200b}', "x".repeat(2000)),
        ] {
            assert!(!bounded_echo(&shape).contains("hunter"), "{shape:.60}");
            assert!(
                !bounded_detail(&shape, 256).contains("hunter"),
                "{shape:.60}"
            );
            assert!(value_has_credential_shape(&shape), "{shape:.60}");
            assert!(
                !history_line(1, "note.text", &shape).contains("hunter"),
                "{shape:.60}"
            );
            assert!(
                !history_line(1, &shape, "west").contains("hunter"),
                "{shape:.60}"
            );
            assert!(!export_with(&shape).contains("hunter"), "{shape:.60}");
            assert!(argv_has_credentials(&[shape.clone()]), "{shape:.60}");
        }
        for benign in [
            "passage&amp;ast;west",
            "password&ast;&ast;policy",
            "require-password&ast;&ast;true",
            "passage*west",
            "keyboard*layout",
            "password*policy",
        ] {
            assert_eq!(bounded_echo(benign), benign, "{benign:?}");
            assert!(!value_has_credential_shape(benign), "{benign:?}");
        }
        // Generative depth / dropped bounds / separator-split
        // key-marker / spaced entity / marker shield / leet
        // marker: one judgement however encoded or split,
        // short and cap-straddling, benign twins exact.
        for shape in [
            format!("password&{}ast;hunter2zz", "amp;".repeat(16)),
            format!("password&{}ast;hunter2zz", "amp;".repeat(17)),
            format!("bearer&{}ast;hunter2zz", "amp;".repeat(17)),
            format!(
                "token&{}sol;hunter2zz{}",
                "amp;".repeat(20),
                "x".repeat(2000)
            ),
            format!("pass{}word&ast;hunter2zz", "\u{200b}".repeat(200)),
            format!("pass{}word&ast;hunter2zz", "\u{00a0}".repeat(200)),
            format!("password{}&ast;hunter2zz", "\u{200b}".repeat(200)),
            format!(
                "pass{}word&ast;hunter2zz{}",
                "\u{200b}".repeat(200),
                "x".repeat(2000)
            ),
            "pass&ast;word&ast;hunter2zz".to_string(),
            "pass&sol;word&ast;hunter2zz".to_string(),
            "pass\\word&ast;hunter2zz".to_string(),
            "pass|word&ast;hunter2zz".to_string(),
            "pass#word&ast;hunter2zz".to_string(),
            "pass~word&ast;hunter2zz".to_string(),
            "bea&ast;rer&ast;hunter2zz".to_string(),
            "bea&ast;rer hunter2zz".to_string(),
            "pass/word=hunter2zz".to_string(),
            "pass\u{0301}word&ast;hunter2zz".to_string(),
            "pass\u{0301}word=hunter2zz".to_string(),
            "password &ast;hunter2zz".to_string(),
            "password &ast; hunter2zz".to_string(),
            "bearer &ast; hunter2zz".to_string(),
            "pa$$word &ast; hunter2zz".to_string(),
            "bearer<redacted>hunter2zz".to_string(),
            "bearer <redacted>hunter2zz".to_string(),
            "bearer&ast;<redacted> hunter2zz".to_string(),
            format!("bearer<redacted>hunter2zz{}", "x".repeat(2000)),
            "b3arer&ast;hunter2zz".to_string(),
            "b34rer&ast;hunter2zz".to_string(),
            "b3arer hunter2zz".to_string(),
            "b3arer=hunter2zz".to_string(),
            format!("password&{}ast;hunter2zz", "amp;".repeat(40)),
            "password&#38;#38;#42;hunter2zz".to_string(),
            "password%25252Ahunter2zz".to_string(),
            "bearer[redacted]hunter2zz".to_string(),
            "bea|rer|hunter2zz".to_string(),
            "pass word&ast;hunter2zz".to_string(),
            "api key&ast;hunter2zz".to_string(),
        ] {
            assert!(!bounded_echo(&shape).contains("hunter"), "{shape:.60}");
            assert!(
                !bounded_detail(&shape, 256).contains("hunter"),
                "{shape:.60}"
            );
            assert!(value_has_credential_shape(&shape), "{shape:.60}");
            assert!(
                !history_line(1, "note.text", &shape).contains("hunter"),
                "{shape:.60}"
            );
            assert!(
                !history_line(1, &shape, "west").contains("hunter"),
                "{shape:.60}"
            );
            assert!(!export_with(&shape).contains("hunter"), "{shape:.60}");
            assert!(argv_has_credentials(&[shape.clone()]), "{shape:.60}");
        }
        // Any-split identity / partial tail / planted marker
        // variants / spaced entity / prose divergence: any
        // non-alphanumeric split folds key/marker whole, no
        // partial redaction exposes the tail, planted
        // markers never shield, flag prose exact everywhere.
        let mut any_split_shapes: Vec<String> = [
            "pass:word&ast;hunter2zz",
            "pass=word&ast;hunter2zz",
            "pass&colon;word&ast;hunter2zz",
            "pass&equals;word&ast;hunter2zz",
            "pass$word&ast;hunter2zz",
            "pass&dollar;word&ast;hunter2zz",
            "pass@word&ast;hunter2zz",
            "bea&semi;rer&ast;hunter2zz",
            "bea&comma;rer&ast;hunter2zz",
            "bea&excl;rer&ast;hunter2zz",
            "bea&rpar;rer&ast;hunter2zz",
            "bea&rsqb;rer&ast;hunter2zz",
            "bea&rcub;rer&ast;hunter2zz",
            "bea&lt;rer&ast;hunter2zz",
            "bea&gt;rer&ast;hunter2zz",
            "bea&quot;rer&ast;hunter2zz",
            "bea&apos;rer&ast;hunter2zz",
            "password &semi; hunter2zz",
            "password &comma; hunter2zz",
            "password &rpar; hunter2zz",
            "password &rsqb; hunter2zz",
            "password &rcub; hunter2zz",
            "password &gt; hunter2zz",
            "bearer[[redacted]]hunter2zz",
            "bearerx[redacted]hunter2zz",
            "bearer&#91;redacted&#93;hunter2zz",
            "bearer&lsqb;redacted&rsqb;hunter2zz",
            "b@arer&ast;hunter2zz",
            "b@arer hunter2zz",
            "b@arer=hunter2zz",
            "bea!rer&ast;hunter2zz",
            "bea$rer&ast;hunter2zz",
            "bea@rer&ast;hunter2zz",
            "bea!rer hunter2zz",
            "bea$rer hunter2zz",
            "bea@rer hunter2zz",
        ]
        .iter()
        .map(|shape| shape.to_string())
        .collect();
        for split in [
            '"', '\'', '(', ')', '<', '>', '?', '[', '{', '^', '`', ',', ';', ']', '}',
        ] {
            any_split_shapes.push(format!("pass{split}word&ast;hunter2zz"));
            any_split_shapes.push(format!("pass{split}word=hunter2zz"));
            any_split_shapes.push(format!("bea{split}rer&ast;hunter2zz"));
            any_split_shapes.push(format!("bea{split}rer hunter2zz"));
        }
        any_split_shapes.push(format!("pass:word&ast;hunter2zz{}", "x".repeat(2000)));
        any_split_shapes.push(format!("bearer[[redacted]]hunter2zz{}", "x".repeat(2000)));
        any_split_shapes.push(format!("bea)rer&ast;hunter2zz{}", "x".repeat(2000)));
        for shape in &any_split_shapes {
            assert!(!bounded_echo(shape).contains("hunter"), "{shape:.60}");
            assert!(
                !bounded_detail(shape, 256).contains("hunter"),
                "{shape:.60}"
            );
            assert!(value_has_credential_shape(shape), "{shape:.60}");
            assert!(
                !history_line(1, "note.text", shape).contains("hunter"),
                "{shape:.60}"
            );
            assert!(
                !history_line(1, shape, "west").contains("hunter"),
                "{shape:.60}"
            );
            assert!(!export_with(shape).contains("hunter"), "{shape:.60}");
            assert!(argv_has_credentials(&[shape.clone()]), "{shape:.60}");
        }

        // Canonical identity / marker variants / flag chain /
        // split-prose divergence: leet-split keys at any
        // position, planted-marker variants and junk of any
        // length, flag/topic chains, and repeated label
        // splits judge one way in every sink, short and
        // cap-straddling, benign twins exact.
        let mut canonical_shapes: Vec<String> = [
            "bearer[redactedx]hunter2zz",
            "bearer[xredacted]hunter2zz",
            "bearer[redact]hunter2zz",
            "bearer[redact ed]hunter2zz",
            "bearer[re dacted]hunter2zz",
            "bearer[r-e-d-a-c-t-e-d]hunter2zz",
            "bearer[r_e_d_a_c_t_e_d]hunter2zz",
            "bearer[r.e.d.a.c.t.e.d]hunter2zz",
            "bearer.redacted.hunter2zz",
            "bearer-redacted-hunter2zz",
            "bearer_redacted_hunter2zz",
            "bearerx.y[redacted]hunter2zz",
            "bearerx [redacted]hunter2zz",
            "password.[redacted].hunter2zz",
            "bearer[redacted].xhunter2zz",
            "bearer[redacted]-xhunter2zz",
            "bearer[redacted]_xhunter2zz",
            "bearer[redacted].hunter2zz",
            "password:true=hunter2zz",
            "password:true:hunter2zz",
            "password*none=hunter2zz",
            "password:required=hunter2zz",
            "token:true=hunter2zz",
            "secret:none=hunter2zz",
            "password policy; hunter2zz",
            "session:timeout; hunter2zz",
            "pass..word=hunter2zz",
            "pass...word=hunter2zz",
            "pass--word=hunter2zz",
            "pass__word=hunter2zz",
            "pass\u{2460}word=hunter2zz",
            "bea\u{2460}rer hunter2zz",
            "bearer qq [r-e-d-a-c-t-e-d] hunter2zz",
            "bearer qq [redact ed] hunter2zz",
            "bearer qq [redactedx] hunter2zz",
            "bearer qq [ redactedx] hunter2zz",
            "bearer qq [[redactedx]] hunter2zz",
            "bearer qq [xredactedx] hunter2zz",
            "bearer qq (redact ed) hunter2zz",
            "bearer qq {redact ed} hunter2zz",
            "bearer qq <redactedx> hunter2zz",
            "password=qq [redactedx] hunter2zz",
            "bearer r-e-d-a-c-t-e-d hunter2zz",
            "bearer redactedx hunter2zz",
            "bearer qq redactedx hunter2zz",
            "bearer qq r-e-d-a-c-t-e-d hunter2zz",
        ]
        .iter()
        .map(|shape| shape.to_string())
        .collect();
        canonical_shapes.push(format!("bearer{}[redacted]hunter2zz", "x".repeat(33)));
        canonical_shapes.push(format!("password={}[redacted]hunter2zz", "x".repeat(33)));
        canonical_shapes.push("bearer a.b.c.d.e.f.g.h.i [redacted] hunter2zz".to_string());
        canonical_shapes.push(format!(
            "bearer {} [redacted] hunter2zz",
            "a.".repeat(63) + "a"
        ));
        canonical_shapes.push(format!("bearer {}[redacted] hunter2zz", "x ".repeat(20)));
        canonical_shapes.push(format!("bearer[{}redacted]hunter2zz", "x".repeat(513)));
        canonical_shapes.push(format!("bearer[redacted{}]hunter2zz", "x".repeat(600)));
        canonical_shapes.push(format!("bearer {}re-dacted hunter2zz", "x".repeat(63)));
        canonical_shapes.push(format!("bearer {}redacted hunter2zz", "x".repeat(200)));
        canonical_shapes.push(format!("pass{}word=hunter2zz", "&ast;".repeat(33)));
        canonical_shapes.push(format!("pass{}word=hunter2zz", "&ast;".repeat(100)));
        canonical_shapes.push(format!("bea{}rer hunter2zz", "*".repeat(40)));
        canonical_shapes.push(format!(
            "bearer a.b.c.d.e.f.g.h.i [redacted] hunter2zz{}",
            "x".repeat(2000)
        ));
        canonical_shapes.push(format!("bearer[redactedx]hunter2zz{}", "x".repeat(2000)));
        canonical_shapes.push(format!("password:true=hunter2zz{}", "x".repeat(2000)));
        canonical_shapes.push(format!(
            "bearer qq [redactedx] hunter2zz{}",
            "x".repeat(2000)
        ));
        canonical_shapes.push(format!(
            "bearer r-e-d-a-c-t-e-d hunter2zz{}",
            "x".repeat(2000)
        ));

        // Junk both directions never shields: a bracketed
        // junk segment, a leet/accented bracketed marker
        // behind a junk word, and bare junk after a marker
        // (or after a bearer/basic marker word) are skipped
        // and the next value judges, short and
        // cap-straddling.
        for shape in [
            "bearer [junk] hunter2zz",
            "bearer (junk) hunter2zz",
            "bearer {junk} hunter2zz",
            "bearer <junk> hunter2zz",
            "bearer [x] hunter2zz",
            "bearer [junk]hunter2zz",
            "bearer [[junk]] hunter2zz",
            "password=[junk] hunter2zz",
            "password: [junk] hunter2zz",
            "token [junk] hunter2zz",
            "bearer x [r3dacted] hunter2zz",
            "bearer x [r\u{e9}dacted] hunter2zz",
            "password=x [r3dacted] hunter2zz",
            "bearer [redacted]x hunter2zz",
            "bearer [redacted] x hunter2zz",
            "bearer [redacted].x hunter2zz",
            "bearer [redacted]-x hunter2zz",
            "bearer [redacted]_x hunter2zz",
            "bearer [redactedx]junk hunter2zz",
            "bearer junk hunter2zz",
            "bearer x y hunter2zz",
            "basic junk hunter2zz",
            "bearer [junk] policy hunter2zz",
            "bearer [hunter2zz] policy",
            "bearer [junk] policy hunter2zz",
            "bearer [hunter2zz] policy",
            "bearer &lsqb;junk&rsqb; hunter2zz",
            "bearer [junk][junk] hunter2zz",
            "bearer [junk] x [junk] hunter2zz",
            "bearer x [junk] hunter2zz",
            "password [junk] hunter2zz",
            "bearer [junk] [redacted] hunter2zz",
            "bearer [redacted] [junk] hunter2zz",
            "bearer x r3dacted hunter2zz",
            "bearer x [r3d-act3d] hunter2zz",
            "bearer [redacted].junk.hunter2zz",
            "bearer [redacted] junk policy hunter2zz",
            "bearer junk policy hunter2zz",
            "bearer [redacted], policy hunter2zz",
            "bearer [redacted]; true hunter2zz",
            "bearer [redacted].policy hunter2zz",
            "bearer [redacted]-policy hunter2zz",
            "bearer [redacted]_policy hunter2zz",
            "bearer [redacted] . policy hunter2zz",
            "bearer [redacted] - policy hunter2zz",
            "bearer [redacted] _ policy hunter2zz",
            "bearer redacted, policy hunter2zz",
            "bearer <redacted>, policy hunter2zz",
            "password [redacted], policy hunter2zz",
            "bearer [redacted]&comma; policy hunter2zz",
            "bearer [redacted]&semi; true hunter2zz",
            "bearer [redacted]\u{200b} policy hunter2zz",
            "bearer [redacted]\u{200b}, policy hunter2zz",
            "bearer [redacted],\u{200b} policy hunter2zz",
            "bearer [redacted] , policy hunter2zz",
            "bearer [redacted]...policy hunter2zz",
            "bearer [redacted],, policy hunter2zz",
            "bearer [junk], policy hunter2zz",
            "bearer [redactedx], policy hunter2zz",
            "bearer [redacted], [junk] policy hunter2zz",
            "bearer [redacted], [junk], policy hunter2zz",
            "bearer [redacted] , , . - _ policy hunter2zz",
            "bearer [redacted]&comma;policy hunter2zz",
            "bearer [redacted]&#44; policy hunter2zz",
            "bearer [redacted]%2C policy hunter2zz",
            "bearer [redacted], policy, hunter2zz",
            "basic [redacted], policy hunter2zz",
            "token [redacted]; true hunter2zz",
        ] {
            canonical_shapes.push(shape.to_string());
        }
        canonical_shapes.push(format!("bearer [{}] hunter2zz", "x".repeat(1000)));
        canonical_shapes.push(format!("bearer [junk] hunter2zz{}", "x".repeat(2000)));
        canonical_shapes.push(format!("bearer x [r3dacted] hunter2zz{}", "x".repeat(2000)));
        canonical_shapes.push(format!("bearer [redacted] x hunter2zz{}", "x".repeat(2000)));
        canonical_shapes.push(format!("bearer junk hunter2zz{}", "x".repeat(2000)));
        // Separator spelling after a clean judged marker
        // never closes marker judgement: punctuation,
        // encoded, and label-joiner steps (including
        // joiner-then-space) preserve the marker state in
        // any mixture or repetition, so the topic/flag
        // segment after the marker is skipped as junk
        // whenever a value follows it, short and
        // cap-straddling. The benign twins with nothing
        // after the topic/flag word stay exact below.
        for shape in [
            "bearer [redacted] policy hunter2zz",
            "bearer [redacted], policy hunter2zz",
            "bearer [redacted]; true hunter2zz",
            "bearer [redacted].policy hunter2zz",
            "bearer [redacted]-policy hunter2zz",
            "bearer [redacted]_policy hunter2zz",
            "bearer [redacted] . policy hunter2zz",
            "bearer [redacted] - policy hunter2zz",
            "bearer [redacted] _ policy hunter2zz",
            "bearer <redacted>, policy hunter2zz",
            "password [redacted], policy hunter2zz",
            "bearer [redacted],; policy hunter2zz",
            "bearer [redacted]., policy hunter2zz",
            "bearer [redacted] ., policy hunter2zz",
            "bearer [redacted].- policy hunter2zz",
            "bearer [redacted] - . policy hunter2zz",
            "bearer [redacted]&comma; policy hunter2zz",
            "bearer [redacted]&semi; true hunter2zz",
            "bearer [redacted]%2c policy hunter2zz",
            "bearer [redacted]\tpolicy hunter2zz",
            "bearer [redacted]/policy hunter2zz",
            "bearer [redacted]: policy hunter2zz",
            "bearer [redacted]=policy hunter2zz",
            "bearer [redacted]) policy hunter2zz",
            "bearer [redacted]\" policy hunter2zz",
            "bearer redacted, policy hunter2zz",
            "bearer (redacted); policy hunter2zz",
            "bearer {redacted}. policy hunter2zz",
            "token [redacted], count hunter2zz",
            "bearer [redacted], policy [junk] hunter2zz",
            "bearer [redacted], pol-icy hunter2zz",
        ] {
            canonical_shapes.push(shape.to_string());
        }
        for shape in [
            "bearer [redacted], policy hunter2zz",
            "bearer [redacted]; true hunter2zz",
            "bearer [redacted].policy hunter2zz",
            "bearer [redacted] . policy hunter2zz",
            "bearer <redacted>, policy hunter2zz",
            "password [redacted], policy hunter2zz",
        ] {
            canonical_shapes.push(format!("{shape}{}", "x".repeat(2000)));
        }
        for key in ["password", "token", "secret"] {
            for split in ['@', '$', '!'] {
                for at in 1..key.len() {
                    canonical_shapes.push(format!("{}{split}{}=hunter2zz", &key[..at], &key[at..]));
                    canonical_shapes.push(format!(
                        "{}{split}{}&ast;hunter2zz",
                        &key[..at],
                        &key[at..]
                    ));
                }
            }
        }
        for key in [
            "apikey",
            "clientsecret",
            "authorization",
            "credential",
            "session",
            "cookie",
            "passphrase",
        ] {
            for split in ['@', '$', '!'] {
                canonical_shapes.push(format!("{}{split}{}=hunter2zz", &key[..3], &key[3..]));
                canonical_shapes.push(format!("{}{split}{} hunter2zz", &key[..3], &key[3..]));
            }
        }
        for shape in &canonical_shapes {
            assert!(!bounded_echo(shape).contains("hunter"), "{shape:.60}");
            assert!(!bounded_render(shape, 64).contains("hunter"), "{shape:.60}");
            assert!(
                !bounded_detail(shape, 256).contains("hunter"),
                "{shape:.60}"
            );
            assert!(value_has_credential_shape(shape), "{shape:.60}");
            assert!(
                !history_line(1, "note.text", shape).contains("hunter"),
                "{shape:.60}"
            );
            assert!(
                !history_line(1, shape, "west").contains("hunter"),
                "{shape:.60}"
            );
            assert!(!export_with(shape).contains("hunter"), "{shape:.60}");
            assert!(argv_has_credentials(&[shape.clone()]), "{shape:.60}");
        }
        // A topic/flag word alone after a judged marker
        // and punctuation stays byte-exact in display
        // sinks; only a chained value after it judges.
        for benign in [
            "bearer [redacted] policy",
            "bearer [redacted], policy",
            "bearer [redacted]; true",
            "bearer [redacted].policy",
            "bearer [redacted]. policy",
            "bearer [redacted] . policy",
            "bearer redacted, policy",
            "password [redacted], policy",
            "the redacted report",
        ] {
            assert_eq!(bounded_echo(benign), benign, "{benign:?}");
            assert_eq!(bounded_detail(benign, 256), benign, "{benign:?}");
        }
        for benign in [
            "session:timeout",
            "cookie:banner",
            "b@arer policy",
            "bea!rer policy",
            "token:count=5",
            "bearer r-e-d-a-c-t-e-d policy",
            "password policy updated",
        ] {
            assert_eq!(bounded_echo(benign), benign, "{benign:?}");
            assert!(!value_has_credential_shape(benign), "{benign:?}");
        }
        // Entity flood contains judgement is linear at
        // caller-max size.
        let entity_flood = "&ast;".repeat(819);
        assert!(!value_has_credential_shape(&entity_flood));
        assert!(bounded_echo(&entity_flood).len() < 128);
        assert!(bounded_echo(&"&ast;".repeat(4000)).len() < 128);
        // Bound floods stay linear: bearer, bracket, and
        // junk-prose floods are scanned once in total, and
        // long benign prose after a marker stands exact.
        assert!(bounded_echo(&"bearer ".repeat(5000)).len() < 128);
        assert!(bounded_echo(&"bearer [junk] ".repeat(5000)).len() < 128);
        assert!(bounded_echo(&"bearer [redacted], policy ".repeat(5000)).len() < 128);
        assert!(bounded_echo(&"bearer [".repeat(5000)).len() < 128);
        assert!(bounded_echo(&format!("bearer {}", "[".repeat(50_000))).len() < 128);
        assert!(bounded_echo(&format!("bearer {}", "word ".repeat(20_000))).len() < 128);
        for benign in ["keyboard [layout] west"] {
            assert_eq!(bounded_echo(benign), benign, "{benign:?}");
            assert!(!value_has_credential_shape(benign), "{benign:?}");
        }
        for benign in [
            "password:true",
            "password:false",
            "password:yes",
            "password:no",
            "password:on",
            "password:off",
            "password:required",
            "password:enabled",
            "password:disabled",
            "password*none",
            "password*null",
            "password none",
            "password null",
            "password/none",
            "password/null",
            "pass, word policy",
            "password, policy",
            "session); host: advanced",
        ] {
            assert_eq!(bounded_echo(benign), benign, "{benign:?}");
            assert!(!value_has_credential_shape(benign), "{benign:?}");
        }
        for benign in [
            "password &ast; policy",
            "password*true",
            "password&ast;true",
            "password&ast;policy",
            "passage&ast;west",
            "secretary&ast;west",
            "keyboard&ast;west",
            "require-password&ast;true",
        ] {
            assert_eq!(bounded_echo(benign), benign, "{benign:?}");
            assert!(!value_has_credential_shape(benign), "{benign:?}");
        }
        for flood in ["\u{200b}".repeat(9000), "\t".repeat(9000)] {
            assert!(bounded_echo(&flood).len() < 128);
            assert!(bounded_detail(&flood, 256).len() < 320);
        }
    }

    #[test]
    fn segment_forms_flood_is_bounded_and_endings_judge() {
        // The quadratic flood shape completes with bounded
        // forms and a bounded judgement.
        let flood = format!("{}=x", "es".repeat(8000));
        assert!(value_has_credential_shape(&flood));
        assert!(redact_window(&flood, 4096).0.contains("[redacted]"));
        assert!(bounded_detail(&flood, 256).len() < 320);
        let forms = segment_forms(&"es".repeat(8000));
        assert!(forms.iter().all(|f| f.len() <= MAX_SEGMENT_FORM_BYTES));
        assert!(forms.iter().any(|f| f == "es"));
        // Long glued endings still judge, plain, plural and
        // leet alike; benign long endings stand.
        let long = "x".repeat(500);
        for ending in [
            "password",
            "passwords",
            "p4ssw0rd",
            "auth",
            "key",
            "secretkey",
        ] {
            assert!(
                credential_segment_core(&format!("{long}{ending}")),
                "{ending}"
            );
        }
        for ending in ["keyboard", "passage", "secretary", "tokenizer", "author"] {
            assert!(
                !credential_segment_core(&format!("{long}{ending}")),
                "{ending}"
            );
        }
        // A short base under a plural flood still surfaces.
        let flooded_key = format!("key{}", "es".repeat(500));
        assert!(segment_forms(&flooded_key).iter().any(|f| f == "key"));
        assert!(credential_segment_core(&flooded_key));
        assert!(credential_name(&format!("{long}.password")));
        assert!(is_sensitive_key(&format!("{long}.password")));
        assert!(!is_sensitive_key("session.timeout"));
        assert!(!is_sensitive_key("cookie.banner"));
    }

    #[test]
    fn wide_traversals_and_backslash_key_alignment() {
        let wide = ConfigValue::Array(vec![ConfigValue::String("west".into()); 10_000]);
        assert!(config_value_has_credentials(&wide));
        assert!(export_value_must_redact("note.text", &wide));
        let nested = ConfigValue::Array(vec![
            ConfigValue::Array(vec![
                ConfigValue::String(
                    "west".into()
                );
                100
            ]);
            100
        ]);
        assert!(config_value_has_credentials(&nested));
        let benign = ConfigValue::Array(vec![ConfigValue::String("west".into()); 100]);
        assert!(!config_value_has_credentials(&benign));
        // Export omits a backslash key segment exactly as
        // import refuses it, so the export reparses. The
        // segment arrives via a quoted key; flatten escapes
        // the literal backslash.
        let quoted = "\"note\\\\west\".text = \"westvalue\"\n";
        let mut cfg = Config::parse(quoted).unwrap();
        assert!(cfg.flatten().iter().any(|(k, _)| k.contains('\\')));
        cfg.set("note.text", ConfigValue::String("east".into()));
        let text = export_text(&cfg);
        assert!(!text.contains("westvalue"), "{text}");
        assert!(text.contains("east"), "{text}");
        assert!(text.contains("omitted"), "{text}");
        assert!(import_preview(&Config::new(), &text).is_ok(), "{text}");
        assert!(import_preview(&Config::new(), quoted).is_err());
    }
}
