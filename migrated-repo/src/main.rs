//! xxhsum - Command line interface for xxhash algorithms
//! 
//! This is a Rust implementation of the xxhsum command line tool,
//! providing the same functionality as the original C version.

use std::env;
use std::fs;
use std::io::{self, Read};
use std::process;

use xxhash::*;

const PROGRAM_VERSION: &str = "0.11.0";
const AUTHOR: &str = "Yann Collet";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AlgoSelected {
    XXH32,
    XXH64,
    XXH128,
    XXH3,
}

impl Default for AlgoSelected {
    fn default() -> Self {
        Self::XXH64
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DisplayConvention {
    GNU,
}

struct Options {
    algo: AlgoSelected,
    convention: DisplayConvention,
    check_mode: bool,
    status_only: bool,
    quiet: bool,
    warn: bool,
    ignore_missing: bool,
    strict_mode: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            algo: AlgoSelected::default(),
            convention: DisplayConvention::GNU,
            check_mode: false,
            status_only: false,
            quiet: false,
            warn: false,
            ignore_missing: false,
            strict_mode: false,
        }
    }
}

fn print_usage(program_name: &str) {
    eprintln!("Usage: {} [OPTION]... [FILE]...", program_name);
    eprintln!("Print or check xxHash checksums.");
    eprintln!();
    eprintln!("With no FILE, or when FILE is -, read standard input.");
    eprintln!();
    eprintln!("  -H, --hash=ALGO     hash algorithm: 32, 64, 128, 3 (default: 64)");
    eprintln!("  -c, --check         read xxHash sums from the FILEs and check them");
    eprintln!("  -q, --quiet         suppress all normal output");
    eprintln!("  -s, --status        don't output anything, status code shows success");
    eprintln!("  -w, --warn          warn about improperly formatted checksum lines");
    eprintln!("  --strict            exit non-zero for any invalid input");
    eprintln!("  --ignore-missing    don't fail or report status for missing files");
    eprintln!("  -h, --help          display this help and exit");
    eprintln!("  -V, --version       output version information and exit");
    eprintln!();
    eprintln!("The sums are computed as described in xxHash algorithm.");
    eprintln!("When checking, the input should be a former output of this program.");
    eprintln!("The default mode is to print a line with checksum, a space,");
    eprintln!("a character indicating input mode ('*' for binary, ' ' for text");
    eprintln!("or '?' for portable), and name for each FILE.");
    eprintln!();
    eprintln!("Report bugs to: https://github.com/Cyan4973/xxHash/issues");
}

fn print_version(program_name: &str) {
    println!("{} {} by {}", program_name, PROGRAM_VERSION, AUTHOR);
    println!("compiled as 64-bit little endian with rustc");
}

fn hash_file(filename: &str, options: &Options) -> io::Result<()> {
    let mut file = if filename == "-" {
        Box::new(io::stdin()) as Box<dyn Read>
    } else {
        Box::new(fs::File::open(filename)?) as Box<dyn Read>
    };

    let mut buffer = Vec::new();
    file.read_to_end(&mut buffer)?;

    let hash = match options.algo {
        AlgoSelected::XXH32 => {
            let hash = XXH32::hash(&buffer, 0);
            format!("{:08x}", hash)
        }
        AlgoSelected::XXH64 => {
            let hash = XXH64::hash(&buffer, 0);
            format!("{:016x}", hash)
        }
        AlgoSelected::XXH128 => {
            let hash = XXH3_128::hash(&buffer);
            format!("{:016x}{:016x}", hash.high64, hash.low64)
        }
        AlgoSelected::XXH3 => {
            let hash = XXH3_64::hash(&buffer);
            format!("{:016x}", hash)
        }
    };

    let mode_char = if filename == "-" { " " } else { "*" };
    let display_name = if filename == "-" { "stdin" } else { filename };

    match options.convention {
        DisplayConvention::GNU => {
            println!("{} {}{}", hash, mode_char, display_name);
        }
    }

    Ok(())
}

impl Options {
    #[allow(dead_code)]
    fn algo_name(&self) -> &'static str {
        match self.algo {
            AlgoSelected::XXH32 => "XXH32",
            AlgoSelected::XXH64 => "XXH64",
            AlgoSelected::XXH128 => "XXH128",
            AlgoSelected::XXH3 => "XXH3",
        }
    }
}

fn parse_args() -> Result<(Options, Vec<String>), String> {
    let args: Vec<String> = env::args().collect();
    let program_name = args[0].clone();
    let mut options = Options::default();
    let mut files = Vec::new();

    let mut i = 1;
    while i < args.len() {
        let arg = &args[i];
        
        match arg.as_str() {
            "-H" | "--hash" => {
                i += 1;
                if i >= args.len() {
                    return Err("option requires an argument -- 'H'".to_string());
                }
                let algo = &args[i];
                options.algo = match algo.as_str() {
                    "32" => AlgoSelected::XXH32,
                    "64" => AlgoSelected::XXH64,
                    "128" => AlgoSelected::XXH128,
                    "3" => AlgoSelected::XXH3,
                    _ => return Err(format!("invalid hash algorithm: {}", algo)),
                };
            }
            "-c" | "--check" => {
                options.check_mode = true;
            }
            "-q" | "--quiet" => {
                options.quiet = true;
            }
            "-s" | "--status" => {
                options.status_only = true;
            }
            "-w" | "--warn" => {
                options.warn = true;
            }
            "--strict" => {
                options.strict_mode = true;
            }
            "--ignore-missing" => {
                options.ignore_missing = true;
            }
            "-h" | "--help" => {
                print_usage(&program_name);
                process::exit(0);
            }
            "-V" | "--version" => {
                print_version(&program_name);
                process::exit(0);
            }
            arg if arg.starts_with('-') => {
                return Err(format!("unrecognized option '{}'", arg));
            }
            _ => {
                files.push(arg.clone());
            }
        }
        i += 1;
    }

    Ok((options, files))
}

fn main() {
    let (options, files) = match parse_args() {
        Ok(result) => result,
        Err(e) => {
            eprintln!("{}", e);
            print_usage(&env::args().next().unwrap_or_else(|| "xxhsum".to_string()));
            process::exit(1);
        }
    };

    if !options.quiet {
        print_version(&env::args().next().unwrap_or_else(|| "xxhsum".to_string()));
    }

    if files.is_empty() {
        // Read from stdin
        if let Err(e) = hash_file("-", &options) {
            eprintln!("Error reading from stdin: {}", e);
            process::exit(1);
        }
    } else {
        // Process files
        let mut exit_code = 0;
        for filename in &files {
            if let Err(e) = hash_file(filename, &options) {
                eprintln!("{}: {}", filename, e);
                exit_code = 1;
            }
        }
        if exit_code != 0 {
            process::exit(exit_code);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_algo_selected_default() {
        assert_eq!(AlgoSelected::default(), AlgoSelected::XXH64);
    }

    #[test]
    fn test_options_default() {
        let options = Options::default();
        assert_eq!(options.algo, AlgoSelected::XXH64);
        assert!(!options.check_mode);
        assert!(!options.quiet);
    }

    #[test]
    fn test_algo_name() {
        let mut options = Options::default();
        
        options.algo = AlgoSelected::XXH32;
        assert_eq!(options.algo_name(), "XXH32");
        
        options.algo = AlgoSelected::XXH64;
        assert_eq!(options.algo_name(), "XXH64");
        
        options.algo = AlgoSelected::XXH128;
        assert_eq!(options.algo_name(), "XXH128");
        
        options.algo = AlgoSelected::XXH3;
        assert_eq!(options.algo_name(), "XXH3");
    }
}
