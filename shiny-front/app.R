library(shiny)
library(bslib)
library(httr)
library(jsonlite)

api_url <- Sys.getenv("SENTINEL_API_URL", "http://127.0.0.1:8000")
`%||%` <- function(x, y) if (is.null(x) || length(x) == 0) y else x

css <- "
.main-panel { background:#f5f7fb; min-height:100vh; }
.top-card { background:white; border:1px solid #e8edf5; border-radius:18px; padding:18px; box-shadow:0 14px 40px rgba(48,58,86,.08); }
.metric-value { font-size:30px; font-weight:700; }
.muted { color:#738096; }
.login-card { max-width:420px; margin:12vh auto; }
"

ui <- page_sidebar(
  theme = bs_theme(version = 5, bootswatch = "flatly", primary = "#6c5ce7"),
  title = "Sentinel SOC",
  tags$head(tags$style(HTML(css))),
  sidebar = sidebar(
    width = 240,
    h4("Sentinel"),
    uiOutput("navigation"),
    hr(),
    actionButton("logout", "Déconnexion", class = "btn-outline-danger w-100")
  ),
  uiOutput("page")
)

server <- function(input, output, session) {
  authenticated <- reactiveVal(FALSE)
  api_handle <- NULL
  alerts_data <- reactiveVal(list())
  priorities_data <- reactiveVal(list())

  output$page <- renderUI({
    if (!authenticated()) {
      card(
        class = "login-card",
        card_header("Connexion sécurisée"),
        textInput("username", "Nom d’utilisateur"),
        passwordInput("password", "Mot de passe"),
        actionButton("login", "Se connecter", class = "btn-primary w-100"),
        uiOutput("login_error")
      )
    } else {
      div(
        class = "main-panel",
        uiOutput("dashboard")
      )
    }
  })

  output$navigation <- renderUI({
    if (!authenticated()) return(NULL)
    radioButtons(
      "section", NULL,
      choices = c("Vue d’ensemble", "Événements", "Agents", "Architecture"),
      selected = "Vue d’ensemble"
    )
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
      POST(
        paste0(api_url, "/api/auth/login"),
        handle = h,
        body = list(username = input$username, password = input$password),
        encode = "json",
        add_headers("X-CSRF-Token" = csrf[[1]])
      ),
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
      if (length(csrf) > 0) {
        tryCatch(POST(
          paste0(api_url, "/api/auth/logout"),
          handle = api_handle,
          add_headers("X-CSRF-Token" = csrf[[1]])
        ), error = function(e) NULL)
      }
    }
    api_handle <<- NULL
    authenticated(FALSE)
  })

  fetch_alerts <- reactive({
    req(authenticated(), api_handle)
    invalidateLater(30000, session)
    response <- tryCatch(
      GET(paste0(api_url, "/api/alerts"), handle = api_handle),
      error = function(e) NULL
    )
    if (is.null(response) || status_code(response) != 200) return(list())
    fromJSON(content(response, "text", encoding = "UTF-8"), simplifyVector = FALSE)
  })

  fetch_priorities <- reactive({
    req(authenticated(), api_handle)
    response <- tryCatch(
      GET(paste0(api_url, "/api/alerts/priorities"), handle = api_handle),
      error = function(e) NULL
    )
    if (is.null(response) || status_code(response) != 200) return(list())
    fromJSON(content(response, "text", encoding = "UTF-8"), simplifyVector = FALSE)
  })

  output$dashboard <- renderUI({
    req(authenticated())
    alerts <- fetch_alerts()
    priorities <- fetch_priorities()
    section <- input$section %||% "Vue d’ensemble"

    if (section == "Vue d’ensemble") {
      critical <- sum(vapply(priorities, function(x) identical(x$priority, "critical"), logical(1)))
      fluidPage(
        h3("Vue d’ensemble"),
        layout_column_wrap(
          width = 1/3,
          card(class = "top-card", p(class = "muted", "Alertes"), div(class = "metric-value", length(alerts))),
          card(class = "top-card", p(class = "muted", "Critiques"), div(class = "metric-value", critical)),
          card(class = "top-card", p(class = "muted", "Agents"), div(class = "metric-value", length(unique(vapply(alerts, function(x) x$agent$name %||% "", character(1))))))
        ),
        card(
          card_header("Données temps réel"),
          p("Source : API FastAPI. Actualisation automatique toutes les 30 secondes."),
          tableOutput("alerts_table")
        )
      )
    } else if (section == "Événements") {
      fluidPage(h3("Événements"), card(tableOutput("alerts_table")))
    } else if (section == "Agents") {
      agents <- unique(vapply(alerts, function(x) x$agent$name %||% "Inconnu", character(1)))
      fluidPage(h3("Agents"), card(HTML(paste0("<ul>", paste0("<li>", htmltools::htmlEscape(agents), "</li>", collapse = ""), "</ul>"))))
    } else {
      fluidPage(
        h3("Architecture"),
        card(
          tags$ol(
            tags$li("Machine cible + agent Wazuh"),
            tags$li("Serveur Wazuh"),
            tags$li("Collecteur et SQLite"),
            tags$li("FastAPI"),
            tags$li("Frontend R Shiny")
          )
        )
      )
    }
  })

  output$alerts_table <- renderTable({
    alerts <- fetch_alerts()
    if (!length(alerts)) return(data.frame(Message = "Aucune alerte disponible"))
    data.frame(
      Alerte = vapply(alerts, function(x) x$rule$description %||% "Sans description", character(1)),
      Agent = vapply(alerts, function(x) x$agent$name %||% "—", character(1)),
      IP = vapply(alerts, function(x) x$agent$ip %||% "—", character(1)),
      Niveau = vapply(alerts, function(x) as.character(x$rule$level %||% "—"), character(1)),
      check.names = FALSE
    )
  }, striped = TRUE, hover = TRUE)
}

shinyApp(ui, server)
