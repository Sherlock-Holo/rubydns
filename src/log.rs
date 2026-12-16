use std::fmt::{self, Write as _};
use std::io::IsTerminal;
use std::{env, io};

use clap::ValueEnum;
use hickory_proto26::op::Message;
use opentelemetry::KeyValue;
use opentelemetry::global;
use opentelemetry::trace::TracerProvider;
use opentelemetry_otlp::tonic_types::transport::ClientTlsConfig;
use opentelemetry_otlp::{SpanExporter, WithExportConfig, WithTonicConfig};
use opentelemetry_sdk::resource::Resource;
use opentelemetry_sdk::trace::{Sampler, SdkTracerProvider};
use tracing::Event;
use tracing::level_filters::LevelFilter;
use tracing_appender::non_blocking::{NonBlockingBuilder, WorkerGuard};
use tracing_log::LogTracer;
use tracing_subscriber::Registry;
use tracing_subscriber::filter::Targets;
use tracing_subscriber::fmt as fmt_subscriber;
use tracing_subscriber::fmt::format::{Compact, Format, FormatEvent, FormatFields, Pretty, Writer};
use tracing_subscriber::fmt::time::SystemTime;
use tracing_subscriber::fmt::{FmtContext, MakeWriter};
use tracing_subscriber::layer::{Layer, SubscriberExt};
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt;

#[derive(Debug, ValueEnum, Eq, PartialEq, Copy, Clone, Default)]
#[value(rename_all = "lower")]
pub enum LogLevel {
    Off,
    Debug,
    #[default]
    Info,
    Warn,
    Error,
}

impl From<LogLevel> for LevelFilter {
    fn from(value: LogLevel) -> Self {
        match value {
            LogLevel::Off => LevelFilter::OFF,
            LogLevel::Debug => LevelFilter::DEBUG,
            LogLevel::Info => LevelFilter::INFO,
            LogLevel::Warn => LevelFilter::WARN,
            LogLevel::Error => LevelFilter::ERROR,
        }
    }
}

impl From<LogLevel> for tracing::Level {
    fn from(value: LogLevel) -> Self {
        match value {
            LogLevel::Off => tracing::Level::ERROR,
            LogLevel::Debug => tracing::Level::DEBUG,
            LogLevel::Info => tracing::Level::INFO,
            LogLevel::Warn => tracing::Level::WARN,
            LogLevel::Error => tracing::Level::ERROR,
        }
    }
}

pub struct LogShutdownGuard {
    _non_blocking_writer_guard: WorkerGuard,
}

impl Drop for LogShutdownGuard {
    fn drop(&mut self) {}
}

/// Wraps a FormatEvent to prefix each log line with OpenTelemetry trace_id and span_id when valid.
struct OtelTraceIdFormat<F> {
    inner: F,
}

impl<F> OtelTraceIdFormat<F> {
    fn new(inner: F) -> Self {
        Self { inner }
    }
}

impl<S, N, F> FormatEvent<S, N> for OtelTraceIdFormat<F>
where
    S: tracing::Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
    F: FormatEvent<S, N>,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> std::fmt::Result {
        use opentelemetry::trace::TraceContextExt;
        let otel_ctx = opentelemetry::Context::current();
        let span_ref = otel_ctx.span();
        let span_context = span_ref.span_context();
        if span_context.is_valid() {
            write!(
                &mut writer,
                "[trace_id={} span_id={}] ",
                span_context.trace_id(),
                span_context.span_id()
            )?;
        }
        self.inner.format_event(ctx, writer, event)
    }
}

pub(crate) struct MessageSummary<'a>(&'a Message);

impl<'a> MessageSummary<'a> {
    pub(crate) fn new(message: &'a Message) -> Self {
        Self(message)
    }
}

impl fmt::Display for MessageSummary<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let header = self.0.header();

        write!(
            f,
            "{}:{}:{}:{:?}:{}:{}/{}/{} [",
            header.id(),
            header.message_type(),
            header.flags(),
            header.response_code(),
            header.op_code(),
            self.0.answers().len(),
            self.0.authorities().len(),
            self.0.additionals().len(),
        )?;

        for (idx, query) in self.0.queries().iter().enumerate() {
            if idx > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{query}")?;
        }

        f.write_char(']')
    }
}

/// Unifies Format<Pretty, _> and Format<Compact, _> into one type for conditional selection.
pub(crate) enum PrettyOrCompact {
    Pretty(Format<Pretty, SystemTime>),
    Compact(Format<Compact, SystemTime>),
}

impl PrettyOrCompact {
    pub(crate) fn fmt_layer<S, W>(is_terminal: bool, writer: W) -> impl Layer<S> + Send + Sync
    where
        S: tracing::Subscriber + for<'a> LookupSpan<'a>,
        W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
    {
        let formatter = if is_terminal {
            Self::Pretty(
                fmt_subscriber::format()
                    .pretty()
                    .with_line_number(true)
                    .with_target(true),
            )
        } else {
            Self::Compact(
                fmt_subscriber::format()
                    .compact()
                    .with_line_number(true)
                    .with_target(true),
            )
        };

        fmt_subscriber::layer()
            .event_format(OtelTraceIdFormat::new(formatter))
            .with_ansi(is_terminal)
            .with_writer(writer)
    }

    fn write_single_line(writer: &mut Writer<'_>, formatted: &str) -> fmt::Result {
        let content = formatted.strip_suffix('\n').unwrap_or(formatted);
        let content = content.strip_suffix('\r').unwrap_or(content);

        if !content.contains(['\n', '\r']) {
            writer.write_str(content)?;

            return writer.write_char('\n');
        }

        let mut rest = content;

        while let Some(idx) = rest.find(['\n', '\r']) {
            writer.write_str(&rest[..idx])?;

            let escaped = if rest.as_bytes()[idx] == b'\n' {
                "\\n"
            } else {
                "\\r"
            };

            writer.write_str(escaped)?;
            rest = &rest[idx + 1..];
        }

        writer.write_str(rest)?;

        writer.write_char('\n')
    }
}

impl<S, N> FormatEvent<S, N> for PrettyOrCompact
where
    S: tracing::Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    #[inline]
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> std::fmt::Result {
        match self {
            PrettyOrCompact::Pretty(f) => f.format_event(ctx, writer, event),

            PrettyOrCompact::Compact(f) => {
                let mut buf = String::new();
                let line_writer = Writer::new(&mut buf);

                f.format_event(ctx, line_writer, event)?;

                Self::write_single_line(&mut writer, &buf)
            }
        }
    }
}

pub fn init_log(
    level: LogLevel,
    otel_endpoint: Option<String>,
    otel_token: Option<String>,
    otel_sampling_rate: f64,
) -> anyhow::Result<LogShutdownGuard> {
    let (writer, guard) = NonBlockingBuilder::default()
        .lossy(false)
        .buffered_lines_limit(512_000)
        .finish(io::stderr());

    let otel_layer = match (otel_endpoint, otel_token) {
        (Some(endpoint), Some(token)) => {
            Some(make_otel_layer(endpoint, token, otel_sampling_rate)?)
        }
        _ => None,
    };

    let fmt_layer = PrettyOrCompact::fmt_layer(io::stderr().is_terminal(), writer);

    let targets = Targets::new().with_default(LevelFilter::TRACE);

    Registry::default()
        .with(otel_layer)
        .with(LevelFilter::from(level))
        .with(targets)
        .with(fmt_layer)
        .init();

    let _ = LogTracer::init();

    Ok(LogShutdownGuard {
        _non_blocking_writer_guard: guard,
    })
}

fn make_otel_layer(
    otel_endpoint: String,
    otel_token: String,
    sampling_rate: f64,
) -> anyhow::Result<impl tracing_subscriber::layer::Layer<Registry>> {
    let use_tls = otel_endpoint.starts_with("https://");

    let mut exporter_builder = SpanExporter::builder()
        .with_tonic()
        .with_endpoint(otel_endpoint);

    if use_tls {
        exporter_builder =
            exporter_builder.with_tls_config(ClientTlsConfig::new().with_enabled_roots());
    }

    let exporter = exporter_builder.build()?;

    let host_name = env::var("HOSTNAME").unwrap_or_else(|_| "unknown".to_string());
    let resource = Resource::builder()
        .with_attributes([
            KeyValue::new("token", otel_token),
            KeyValue::new("service.name", "edns_proxy"),
            KeyValue::new("host.name", host_name),
        ])
        .build();

    let sampler = Sampler::TraceIdRatioBased(sampling_rate.clamp(0.0, 1.0));
    let tracer_provider = SdkTracerProvider::builder()
        .with_sampler(sampler)
        .with_batch_exporter(exporter)
        .with_resource(resource)
        .build();

    let tracer = tracer_provider.tracer("edns_proxy");
    global::set_tracer_provider(tracer_provider);

    Ok(tracing_opentelemetry::layer()
        .with_level(true)
        .with_tracer(tracer))
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::net::Ipv4Addr;
    use std::sync::{Arc, Mutex};

    use hickory_proto26::op::{MessageType, OpCode, Query, ResponseCode};
    use hickory_proto26::rr::{Name, RData, Record, RecordType};
    use tracing::{Subscriber, debug, info, info_span, instrument, subscriber};
    use tracing_subscriber::fmt::MakeWriter;

    use super::*;

    #[derive(Clone, Default)]
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);

    struct BufGuard(Arc<Mutex<Vec<u8>>>);

    impl Write for BufGuard {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);

            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for SharedBuf {
        type Writer = BufGuard;

        fn make_writer(&'a self) -> Self::Writer {
            BufGuard(self.0.clone())
        }
    }

    impl SharedBuf {
        fn contents(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }

        fn clear(&self) {
            self.0.lock().unwrap().clear();
        }
    }

    fn build_compact_subscriber(
        level: LevelFilter,
        buf: SharedBuf,
    ) -> impl Subscriber + Send + Sync {
        let fmt_layer = PrettyOrCompact::fmt_layer(false, buf);

        Registry::default().with(level).with(fmt_layer)
    }

    fn sample_query() -> Message {
        let mut msg = Message::new(39970, MessageType::Query, OpCode::Query);

        msg.set_recursion_desired(true);
        msg.add_query(Query::query(
            Name::from_utf8("stun.sipgate.net.").unwrap(),
            RecordType::A,
        ));

        msg
    }

    fn sample_response() -> Message {
        let mut msg = Message::response(39970, OpCode::Query);

        msg.set_recursion_desired(true);
        msg.set_recursion_available(true);
        msg.set_response_code(ResponseCode::NoError);

        let name = Name::from_utf8("stun.sipgate.net.").unwrap();

        msg.add_query(Query::query(name.clone(), RecordType::A));
        msg.add_answer(Record::from_rdata(
            name,
            60,
            RData::A(Ipv4Addr::new(217, 10, 68, 152).into()),
        ));

        msg
    }

    #[test]
    fn message_summary_is_single_line_and_keeps_query_info() {
        let query = sample_query();
        let query_summary = MessageSummary::new(&query).to_string();

        assert!(!query_summary.contains(['\n', '\r']));
        assert!(query_summary.contains("39970:QUERY:"));
        assert!(query_summary.contains("stun.sipgate.net. IN A"));

        let response = sample_response();
        let resp_summary = MessageSummary::new(&response).to_string();

        assert!(!resp_summary.contains(['\n', '\r']));
        assert!(resp_summary.contains("39970:RESPONSE:"));
        assert!(resp_summary.contains("NoError"));
        assert!(resp_summary.contains("1/0/0"));
        assert!(resp_summary.contains("stun.sipgate.net. IN A"));
    }

    #[test]
    fn compact_formatter_escapes_embedded_newlines_into_single_line() {
        let buf = SharedBuf::default();
        let subscriber = build_compact_subscriber(LevelFilter::DEBUG, buf.clone());
        let message = sample_query();

        subscriber::with_default(subscriber, || {
            let span = info_span!("outer", multi = "line1\nline2\r\nline3");
            let _enter = span.enter();

            debug!(%message, "parse udp message done");
        });

        let output = buf.contents();

        assert!(output.ends_with('\n'));
        assert!(!output[..output.len() - 1].contains(['\n', '\r']));
        assert!(output.contains("stun.sipgate.net. IN A"));
        assert!(output.contains("\\n"));
        assert!(output.contains("\\r"));
    }

    #[instrument(
        skip(message),
        fields(request = %MessageSummary::new(&message)),
        err
    )]
    fn instrumented_send(message: Message, fail: bool) -> anyhow::Result<Message> {
        if fail {
            Err(anyhow::anyhow!("upstream timeout"))
        } else {
            let resp = sample_response();

            info!(
                cache = false,
                response = %MessageSummary::new(&resp),
                "dns query handled"
            );

            Ok(resp)
        }
    }

    #[test]
    fn info_level_logs_single_line_summary_on_success_and_error() {
        let buf = SharedBuf::default();
        let subscriber = build_compact_subscriber(LevelFilter::INFO, buf.clone());

        subscriber::with_default(subscriber, || {
            let _ = instrumented_send(sample_query(), false).unwrap();
            let ok_output = buf.contents();

            assert_eq!(ok_output.lines().count(), 1);
            assert!(ok_output.ends_with('\n'));
            assert!(ok_output.contains("INFO"));
            assert!(ok_output.contains("dns query handled"));
            assert!(ok_output.contains("39970:QUERY:"));
            assert!(ok_output.contains("39970:RESPONSE:"));
            assert!(ok_output.contains("stun.sipgate.net. IN A"));
            assert!(!ok_output.contains("; header"));

            buf.clear();

            let _ = instrumented_send(sample_query(), true);
        });

        let err_output = buf.contents();

        assert_eq!(err_output.lines().count(), 1);
        assert!(err_output.ends_with('\n'));
        assert!(err_output.contains("ERROR"));
        assert!(err_output.contains("upstream timeout"));
        assert!(err_output.contains("39970:QUERY:"));
        assert!(err_output.contains("stun.sipgate.net. IN A"));
        assert!(!err_output.contains("; header"));
    }
}
