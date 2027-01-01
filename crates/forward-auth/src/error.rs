use crate::limits::{MAX_GROUPS, MAX_HOSTS, MAX_PATHS};


pub const RIGHTS_FILE: &str = "forward-auth-rights";


pub const KEYS_FILE: &str = "forward-auth-keys";


pub const SERVICES_KEY: &str = "services";


pub const TOO_LARGE: &str = "too_large";


pub const TOO_MANY_SERVICES: &str = "too_many_services";


pub const TOO_MANY_HOSTS: &str = "too_many_hosts";


pub const TOO_MANY_PATHS: &str = "too_many_paths";


pub const TOO_MANY_GROUPS: &str = "too_many_groups";


pub const EMPTY_GROUPS: &str = "empty_groups";


pub const DUPLICATE_KEY: &str = "duplicate_key";


pub const NOT_A_LIST: &str = "not_a_list";


pub const NO_HOST: &str = "no_host";


pub const NO_SERVICE: &str = "no_service";


pub const BAD_NAME: &str = "bad_name";


pub const BAD_HOST: &str = "bad_host";


pub const BAD_PATH: &str = "bad_path";


pub const BAD_GROUP: &str = "bad_group";


pub const DUPLICATE_NAME: &str = "duplicate_name";


pub const CONFLICT: &str = "conflict";


pub const INVALID_FILE: &str = "the document is not a valid rights file";


pub const FORBIDDEN_CHARACTER: &str = "percent signs and comments are not allowed";


pub const READ_DIRECTORY: &str = "the directory is refused";


pub const READ_SYMLINK: &str = "the file is a symlink";


pub const READ_NOT_REGULAR: &str = "the file is not a regular file";


pub const READ_OWNER: &str = "the file is not owned by root or the service user";


pub const READ_MODE: &str = "the file is writable by group or others";


pub const READ_LINKS: &str = "the file has more than one link";


pub const READ_NOT_UTF8: &str = "the file is not valid UTF-8";


pub const READ_IO: &str = "the file cannot be read";


/// The named bound of a list key of a service, with its limit.
pub const LIST_BOUNDS: [(&str, usize, &str); 3] = [
    ("hosts", MAX_HOSTS, TOO_MANY_HOSTS),
    ("paths", MAX_PATHS, TOO_MANY_PATHS),
    ("groups", MAX_GROUPS, TOO_MANY_GROUPS),
];
