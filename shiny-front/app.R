library(shiny)
library(bslib)
library(httr)
library(jsonlite)

api_url <- Sys.getenv("SENTINEL_API_URL", "http://127.0.0.1:8000")
`%||%` <- function(x, y) if (is.null(x) || length(x) == 0) y else x

css <- "
:root { --ink:#18202f; --muted:#738096; --violet:#6c5ce7; --paper:#f5f7fb; --line:#e8edf5; }
html, body { background:var(--paper)!important; color:var(--ink)!important; }
#sentinel-app { min-height:100vh; }
.sentinel-sidebar { position:fixed; z-index:40; inset:0 auto 0 0; width:238px; height:100vh; overflow-y:auto; background:rgba(255,255,255,.97)!important; border-right:1px solid var(--line)!important; padding:26px 18px!important; box-shadow:10px 0 35px rgba(48,58,86,.04); }
.sentinel-main { min-height:100vh; margin-left:238px; background:var(--paper); }
.bslib-page-sidebar>.main { margin-left:238px!important; padding:0!important; background:var(--paper); }
.bslib-page-sidebar>.sidebar { position:fixed!important; width:238px!important; inset:0 auto 0 0!important; height:100vh!important; background:rgba(255,255,255,.96)!important; border-right:1px solid var(--line)!important; padding:26px 18px!important; }
.bslib-page-sidebar .sidebar-toggle { display:none; }
.brand-row { display:flex; align-items:center; gap:11px; height:42px; margin:0 8px 30px; font-size:20px; font-weight:800; }
.brand-mark { width:34px; height:34px; border-radius:11px; background:var(--ink); color:white!important; display:grid; place-items:center; box-shadow:0 7px 16px rgba(24,32,47,.18); }
.nav-title { color:#aeb5c3; font-size:9px; letter-spacing:.14em; text-transform:uppercase; margin:16px 12px 5px; }
.section-nav .radio { margin:3px 0; }
.section-nav .shiny-options-group { display:flex; flex-direction:column; gap:5px; }
.section-nav label.radio-inline, .section-nav label.radio { height:44px; display:flex!important; align-items:center; gap:10px; border-radius:12px; padding:10px 13px!important; margin:0!important; color:#7b8495; font-weight:600; }
.section-nav input[type=radio] { display:none; }
.section-nav label.radio:has(input:checked) { background:#eeeafd; color:var(--violet); }
.topbar { height:76px; display:flex; align-items:center; justify-content:flex-end; gap:12px; padding:0 38px; background:rgba(255,255,255,.78); border-bottom:1px solid var(--line); backdrop-filter:blur(16px); position:sticky; top:0; z-index:20; }
.content { max-width:1450px; margin:auto; padding:30px 38px 50px; }
.hero { min-height:118px; display:flex; align-items:center; justify-content:space-between; }
.eyebrow { color:var(--violet); font-size:11px; font-weight:800; letter-spacing:.14em; text-transform:uppercase; }
.hero h2 { font-size:31px!important; letter-spacing:-.03em; margin:5px 0; }
.hero-sub { color:var(--muted); }
.hero-orbit { width:145px; height:100px; border:1px solid #ddd8fb; border-radius:50%; display:grid; place-items:center; transform:rotate(-12deg); }
.hero-orbit span { width:48px; height:48px; border-radius:50%; background:white; display:grid; place-items:center; color:var(--violet); font-weight:800; box-shadow:0 8px 25px rgba(77,68,139,.16); transform:rotate(12deg); }
.metric-grid { display:grid; grid-template-columns:repeat(4,1fr); gap:14px; margin:20px 0 16px; }
.metric-card { background:rgba(255,255,255,.88); border:1px solid #e8edf5; border-radius:16px; min-height:105px; padding:18px; box-shadow:0 14px 40px rgba(48,58,86,.08); transition:.25s; }
.metric-card:hover { transform:translateY(-3px); }
.metric-label { color:var(--muted); font-size:11px; }.metric-value { font-size:25px!important; font-weight:800!important; margin:5px 0 2px!important; }
.metric-meta { color:#36b37e; font-size:9px; }
.panel { background:white; border:1px solid #e8edf5; border-radius:18px; box-shadow:0 14px 40px rgba(48,58,86,.08); padding:20px 22px; margin-bottom:16px; }
.panel h3 { font-size:16px; margin:0 0 14px; }
.dashboard-grid { display:grid; grid-template-columns:minmax(0,1.75fr) minmax(280px,.75fr); gap:16px; }
.alerts-table { border-collapse:collapse; width:100%; }.alerts-table th { background:#fafbfc; color:#9aa3b4; font-size:9px; text-transform:uppercase; }.alerts-table td,.alerts-table th { padding:12px 14px; border-bottom:1px solid #f0f2f6; }
.source-row { display:flex; justify-content:space-between; border-top:1px solid #f0f2f6; padding:12px 0; }.source-row strong { font-size:11px; }.source-health { color:#36b37e; background:#edf8f4; border-radius:7px; padding:5px 8px; font-size:8px; }
.agent-grid { display:grid; grid-template-columns:repeat(3,1fr); gap:12px; }.agent-card { background:white; border:1px solid var(--line); border-radius:16px; padding:17px; }.agent-avatar { width:38px; height:38px; border-radius:12px; background:#eeeafd; color:var(--violet); display:grid; place-items:center; font-weight:800; }
.login-shell { min-height:100vh; display:grid; place-items:center; background:radial-gradient(circle at 90% 10%,#ded8ff 0 18%,transparent 18%),#f5f7fb; }
.login-card { width:min(420px,92vw); background:white; border:1px solid var(--line); border-radius:22px; padding:34px; box-shadow:0 24px 70px rgba(48,58,86,.12); }
.login-card h2 { margin:4px 0 8px; }.login-card .subtitle { color:var(--muted); }
.topbar button { margin-left:8px; }
@media(max-width:1100px){.metric-grid{grid-template-columns:repeat(2,1fr)}.dashboard-grid{grid-template-columns:1fr}.agent-grid{grid-template-columns:repeat(2,1fr)}}
@media(max-width:760px){.sentinel-sidebar{transform:translateX(-105%); transition:.3s}.sentinel-sidebar.mobile-open{transform:none}.sentinel-main{margin-left:0}.content{padding:22px 18px}.metric-grid{grid-template-columns:1fr}.hero-orbit{display:none}.topbar{padding:0 18px}}
"

ui <- fluidPage(
  tags$head(tags$style(HTML(css))),
  uiOutput("root")
)

server <- function(input, output, session) {
  authenticated <- reactiveVal(FALSE)
  api_handle <- NULL
  refresh_tick <- reactiveVal(0)

  output$root <- renderUI({
    if (!authenticated()) {
      div(
        class = "login-shell",
        div(
          class = "login-card",
          div(class = "eyebrow", "ESPACE SÉCURISÉ"),
          h2("Connexion"),
          p(class = "subtitle", "Accédez à votre console de supervision."),
          textInput("username", "Nom d’utilisateur"),
          passwordInput("password", "Mot de passe"),
          actionButton("login", "Se connecter", class = "btn-primary w-100", style = "background:#18202f;border-color:#18202f"),
          uiOutput("login_error")
        )
      )
    } else {
      div(id="sentinel-app",
        div(
          class = "sentinel-sidebar",
          div(class = "brand-row", div(class = "brand-mark", "S"), "Sentinel"),
          div(class = "nav-title", "Sécurité"),
          div(
            class = "section-nav",
            radioButtons("section", NULL, choices = c("Vue d’ensemble", "Événements", "Threat hunting", "Agents", "Modules Wazuh", "Règles & décoders", "Investigations", "Architecture"), selected = "Vue d’ensemble")
          )
        ),
        div(
          class = "sentinel-main",
          div(class = "topbar", actionButton("refresh", "Actualiser", class = "btn-dark"), actionButton("logout", "Déconnexion", class = "btn-outline-secondary")),
          uiOutput("workspace")
        )
      )
    }
  })

  observeEvent(input$login, {
    req(input$username, input$password)
    h <- handle(api_url)
    login_page <- tryCatch(GET(paste0(api_url, "/login"), handle = h), error = function(e) NULL)
    if (is.null(login_page) || status_code(login_page) != 200) {
      output$login_error <- renderUI(div(class = "text-danger mt-2", "API indisponible"))
      return()
    }
    cookie_table <- cookies(h)
    csrf <- cookie_table$value[cookie_table$name == "sentinel_csrf"]
    if (length(csrf) == 0) {
      output$login_error <- renderUI(div(class = "text-danger mt-2", "Jeton CSRF indisponible"))
      return()
    }
    response <- tryCatch(
      POST(paste0(api_url, "/api/auth/login"), handle = h,
           body = list(username = input$username, password = input$password), encode = "json",
           add_headers("X-CSRF-Token" = csrf[[1]])),
      error = function(e) NULL
    )
    if (is.null(response) || status_code(response) != 200) {
      output$login_error <- renderUI(div(class = "text-danger mt-2", "Identifiants invalides"))
      return()
    }
    api_handle <<- h
    authenticated(TRUE)
  })

  observeEvent(input$logout, {
    if (!is.null(api_handle)) {
      cookie_table <- cookies(api_handle)
      csrf <- cookie_table$value[cookie_table$name == "sentinel_csrf"]
      if (length(csrf) > 0) tryCatch(POST(paste0(api_url, "/api/auth/logout"), handle = api_handle, add_headers("X-CSRF-Token" = csrf[[1]])), error=function(e) NULL)
    }
    api_handle <<- NULL
    authenticated(FALSE)
  })

  observeEvent(input$refresh, {
    refresh_tick(refresh_tick() + 1)
  })

  fetch_alerts <- reactive({
    req(authenticated(), api_handle)
    refresh_tick()
    invalidateLater(30000, session)
    response <- tryCatch(GET(paste0(api_url, "/api/alerts"), handle = api_handle), error=function(e) NULL)
    if (is.null(response) || status_code(response) != 200) return(list())
    fromJSON(content(response, "text", encoding="UTF-8"), simplifyVector=FALSE)
  })

  fetch_priorities <- reactive({
    req(authenticated(), api_handle)
    refresh_tick()
    response <- tryCatch(GET(paste0(api_url, "/api/alerts/priorities"), handle=api_handle), error=function(e) NULL)
    if (is.null(response) || status_code(response) != 200) return(list())
    fromJSON(content(response, "text", encoding="UTF-8"), simplifyVector=FALSE)
  })

  output$workspace <- renderUI({
    req(authenticated())
    alerts <- fetch_alerts()
    priorities <- fetch_priorities()
    section <- input$section %||% "Vue d’ensemble"

    if (section == "Vue d’ensemble") {
      critical <- sum(vapply(priorities, function(x) identical(x$priority, "critical"), logical(1)))
      agents <- unique(vapply(alerts, function(x) x$agent$name %||% "", character(1)))
      div(
        class="content",
        div(class="hero", div(div(class="eyebrow","CENTRE DE COMMANDE"), h2("Bonjour, Analyste."), p(class="hero-sub","Votre panorama de sécurité en temps réel.")), div(class="hero-orbit", span("SOC"))),
        div(class="metric-grid",
          div(class="metric-card", div(class="metric-label","Alertes totales"), div(class="metric-value",length(alerts)), div(class="metric-meta","chargées depuis SQLite")),
          div(class="metric-card", div(class="metric-label","Critiques"), div(class="metric-value",critical), div(class="metric-meta","priorité calculée")),
          div(class="metric-card", div(class="metric-label","Temps moyen"), div(class="metric-value","N/D"), div(class="metric-meta","non fourni")),
          div(class="metric-card", div(class="metric-label","Agents"), div(class="metric-value",length(agents)), div(class="metric-meta","observés"))
        ),
        div(class="dashboard-grid",
          div(class="panel", h3("Activité & risques"), p(class="muted",paste(length(alerts),"événement(s) chargé(s)")), div(class="source-row",strong("Source principale"),span(class="source-health","API disponible"))),
          div(class="panel", h3("Santé des sources"), div(class="source-row",strong("API FastAPI"),span(class="source-health","Disponible")), div(class="source-row",strong("Agents"),span(class="source-health",paste(length(agents),"présent(s)"))))
        ),
        div(class="panel", h3("Alertes prioritaires"), uiOutput("alerts_overview"))
      )
    } else if (section == "Événements") {
      div(class="content", h2("Événements"), div(class="panel",uiOutput("alerts_overview")))
    } else if (section == "Agents") {
      agents <- unique(vapply(alerts, function(x) x$agent$name %||% "Inconnu", character(1)))
      cards <- lapply(agents, function(a) div(class="agent-card",div(class="agent-avatar",substr(a,1,2)),h4(a),p(class="muted","Agent observé")))
      div(class="content",h2("Agents"),div(class="agent-grid",cards))
    } else if (section == "Architecture") {
      div(class="content",h2("Architecture réseau"),div(class="panel",tags$ol(tags$li("Machine cible + agent Wazuh"),tags$li("Serveur Wazuh"),tags$li("Collecteur"),tags$li("SQLite"),tags$li("FastAPI"),tags$li("Frontend R Shiny"))))
    } else {
      div(class="content",h2(section),div(class="panel",p("Vue dédiée disponible. Les données affichées sont dérivées des alertes chargées lorsque applicable."),uiOutput("alerts_overview")))
    }
  })

  output$alerts_overview <- renderUI({
    alerts <- fetch_alerts()
    if (!length(alerts)) return(p("Aucune alerte disponible"))
    rows <- lapply(alerts, function(x) {
      tags$tr(
        tags$td(x$rule$description %||% "Sans description"),
        tags$td(x$agent$name %||% "—"),
        tags$td(paste("Niveau", x$rule$level %||% "—")),
        tags$td(x$agent$ip %||% "—")
      )
    })
    tags$table(class="alerts-table",tags$thead(tags$tr(tags$th("Alerte"),tags$th("Source"),tags$th("Sévérité"),tags$th("IP"))),tags$tbody(rows))
  })
}

shinyApp(ui, server)
