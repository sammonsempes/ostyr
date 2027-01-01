use core_config::load::load_file;
use intel_feeds::export::type_label;
use intel_feeds::export_config::{validate_export_file, ExportFile};
use intel_feeds::export_page::{decode_cursor, encode_cursor, export_page, Cursor, ExportSkips, PageRequest};
use std::error::Error;
use std::io::{stderr, stdout, Write};
use std::path::Path;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;


const MAX_PAGES: usize = 100_000;


struct Walk {
    after: Option<Cursor>,
    more: bool,
    pages: usize,
    skipped: ExportSkips,
}


fn walk(settings: &str, tenant: &str, limit: usize, added_after: Option<OffsetDateTime>, next: Option<&String>) -> Result<(), Box<dyn Error>> {
    let file: ExportFile = load_file(Path::new(settings))?;
    validate_export_file(&file, &[])?;
    let start = Walk {
        after: next.map(|token| decode_cursor(token)).transpose()?,
        more: true,
        pages: 0,
        skipped: ExportSkips::default(),
    };
    let done = (0..MAX_PAGES).try_fold(start, |state, _| -> Result<Walk, Box<dyn Error>> {
        if state.more {
            let request = PageRequest {
                limit,
                added_after,
                after: state.after,
            };
            let page = export_page(&file.clickhouse, tenant, OffsetDateTime::now_utc(), &file.policy, &request)?;
            page.items.iter().try_for_each(|item| {
                writeln!(
                    stdout(),
                    "{}\t{}\t{:?}\t{}",
                    type_label(item.ioc.ioc_type),
                    item.ioc.value,
                    item.ioc.tlp,
                    item.date_added
                )
            })?;
            Ok(Walk {
                after: page.next.as_ref().map(|cursor| decode_cursor(&encode_cursor(cursor))).transpose()?,
                more: page.more,
                pages: state.pages + 1,
                skipped: ExportSkips {
                    not_utf8: state.skipped.not_utf8 + page.skipped.not_utf8,
                    too_broad: state.skipped.too_broad + page.skipped.too_broad,
                    not_canonical: state.skipped.not_canonical + page.skipped.not_canonical,
                },
            })
        } else {
            Ok(state)
        }
    })?;
    writeln!(stderr(), "pages={} skipped={:?} complete={}", done.pages, done.skipped, !done.more)?;
    Ok(())
}


fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [settings, tenant, limit] => walk(settings, tenant, limit.parse()?, None, None),
        [settings, tenant, limit, added_after] => walk(
            settings,
            tenant,
            limit.parse()?,
            Some(OffsetDateTime::parse(added_after, &Rfc3339)?),
            None,
        ),
        [settings, tenant, limit, added_after, next] => {
            let after = (added_after != "-").then(|| OffsetDateTime::parse(added_after, &Rfc3339)).transpose()?;
            walk(settings, tenant, limit.parse()?, after, Some(next))
        }
        _ => Err("usage: intel_export <export-file> <tenant> <limit> [added-after-rfc3339|-] [next]".into()),
    }
}
