required <- c("shiny", "bslib", "httr", "jsonlite")
missing <- required[!vapply(required, requireNamespace, logical(1), quietly = TRUE)]
if (length(missing)) {
  stop(paste("Packages R manquants :", paste(missing, collapse = ", ")))
}

shiny::runApp(
  normalizePath("."),
  host = Sys.getenv("SHINY_HOST", "127.0.0.1"),
  port = as.integer(Sys.getenv("SHINY_PORT", "3838")),
  launch.browser = FALSE
)
