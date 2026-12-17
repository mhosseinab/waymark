use std::path::PathBuf;

pub(crate) enum Query {
    Port(Transport, u16),
    File(PathBuf),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Transport {
    Tcp,
    Udp,
}

impl Transport {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }
}

#[derive(Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct Owner {
    pub pid: u32,
    pub name: String,
    pub endpoint: String,
}

pub(crate) struct Report {
    pub owners: Vec<Owner>,
    pub scope: String,
}

pub(crate) fn find(query: Query) -> Result<Report, String> {
    let mut report = match query {
        Query::Port(transport, port) => crate::native::port_owners(transport, port)?,
        Query::File(path) => {
            let path = std::path::absolute(path).map_err(|error| error.to_string())?;
            let metadata = path
                .metadata()
                .map_err(|error| format!("Cannot read file: {error}"))?;
            if !metadata.is_file() {
                return Err("Choose a regular file.".into());
            }
            crate::native::file_owners(&path, &metadata)?
        }
    };
    report.owners.sort_unstable();
    report.owners.dedup();
    Ok(report)
}

pub(crate) fn matches_port(endpoint: &str, port: u16) -> bool {
    endpoint
        .rsplit_once(':')
        .and_then(|(_, value)| value.parse().ok())
        == Some(port)
}
