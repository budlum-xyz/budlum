//! What runs for a while: the drive and the apps' spaces on this device, and
//! a file that goes from one screen to another camera.

use crate::bench::Bench;
use crate::deeds::{asked, disk, invite_into, named, print_code, put_bytes, read_code, wished};
use crate::home::{kit, Work};
use crate::machine::Films;
use crate::ways::Node;
use crate::{no, Did, Home, HomeError};
use bud_app::drive::Drive;
use bud_app::http::{answer, listen};
use bud_app::space::{Apps, Space};
use bud_circle::shelf::Machine as _;
use bud_circle::Circle;
use bud_core::circle_book::Id;
use bud_core::content_id::ContentId;
use bud_core::wallet_data::Catalog;
use bud_sync::air::{Heard, Receiver, Sender, Source, LONGEST};
use std::cell::Cell;
use std::collections::BTreeSet;
use std::net::TcpListener;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// How long the network is worked with before its hour is asked again.
const ROUND: Duration = Duration::from_secs(300);
/// Between two looks for envelopes of the apps.
const LOOK: Duration = Duration::from_secs(10);
/// Between two looks at the door.
const REST: Duration = Duration::from_millis(50);
/// A file leans on this many others in the air.
const LEANS: usize = 4;

/// Milliseconds of this device's clock.
fn millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn app_name(name: &str) -> Did<()> {
    let plain = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
    if name.is_empty() || name.len() > 64 || !name.chars().all(plain) {
        return no("an app's name has 1 to 64 letters, digits, - and _");
    }
    Ok(())
}

/// Gives an app a space of its own and returns its pass, which is shown once.
/// `from` names a circle this device joined for it on another device's
/// invitation.
///
/// # Errors
///
/// The app has one, or the disk.
pub fn give(home: &mut Home, app: &str, from: Option<&str>) -> Did<String> {
    app_name(app)?;
    if home.kept.borrow().apps.contains_key(app) {
        return no(format!("{app} has a space already"));
    }
    let circle = match from {
        None => Circle::found(false, app, &Catalog::default(), home.now)?,
        Some(name) => {
            let is = |c: &Circle| c.called() == name && !c.is_personal();
            let at = home.circles.iter().position(is);
            let at = at.ok_or_else(|| HomeError::Asked(format!("no circle is called {name}")))?;
            home.circles.remove(at)
        }
    };
    let mut apps = Apps::default();
    let given = apps.give(app, Space::new(circle)).map_err(asked)?;
    for (_, pass, space) in apps.all() {
        home.rooms.save_space(app, space)?;
        home.kept.borrow_mut().apps.insert(app.to_owned(), *pass);
        if from.is_some() {
            home.rooms.drop_circle(space.circle().id())?;
        }
    }
    home.save()?;
    Ok(given.pass)
}

/// Lets another device of the person into the space of an app.
///
/// # Errors
///
/// The network.
pub fn invite(work: &Work<'_, '_>, app: &str, wish: &[u8]) -> Did<Vec<u8>> {
    app_name(app)?;
    let (package, receive) = wished(wish)?;
    let mut space = work.bench.rooms.space(app)?;
    let sealed = invite_into(&work.bench, space.circle(), (package, &receive), true)?;
    work.bench.rooms.save_space(app, &space)?;
    Ok(sealed)
}

/// Takes the space of an app away from this device.
///
/// # Errors
///
/// It has none.
pub fn take(home: &Home, app: &str) -> Did<()> {
    app_name(app)?;
    if home.kept.borrow_mut().apps.remove(app).is_none() {
        return no(format!("{app} has no space"));
    }
    home.save()?;
    for kind in ["circle", "records"] {
        let path = home.rooms.at("apps").join(format!("{app}.{kind}"));
        std::fs::remove_file(&path).map_err(disk(&path))?;
    }
    Ok(())
}

fn load(bench: &Bench<'_, '_>) -> Did<Apps> {
    let names = bench.kept.borrow().apps.clone();
    let mut apps = Apps::default();
    for (app, pass) in names {
        let space = bench.rooms.space(&app)?;
        apps.keep(&app, pass, space);
    }
    Ok(apps)
}

/// Sends and reads the changes of every app.
fn carry(bench: &Bench<'_, '_>, apps: &mut Apps, look: bool) -> Did<()> {
    for (app, _, space) in apps.all() {
        let mut post = *bench;
        let sent = kit(bench, |kit| {
            let sent = space.tick(kit, &mut post, millis());
            // What the network refuses now is sent by the next look.
            sent.unwrap_or_default()
                + usize::from(look) * space.refresh(kit, &mut post).unwrap_or(0)
        });
        if sent > 0 || look {
            bench.rooms.save_space(app, space)?;
        }
    }
    Ok(())
}

/// The drive of a circle, and the address a person gives their system.
///
/// Convenience: what `open` returns; `crates/bud-home/src/main.rs` serves
/// with it.
pub struct Served {
    listener: TcpListener,
    port: u16,
    drive: Drive,
    /// The address.
    pub address: String,
}

/// Opens the door of the drive, on this device alone.
///
/// # Errors
///
/// The port is taken.
pub fn open(home: &Home, port: u16) -> Did<Served> {
    let failed = |e| HomeError::Disk(format!("port {port}"), e);
    let listener = listen(port).map_err(failed)?;
    listener.set_nonblocking(true).map_err(failed)?;
    let port = listener.local_addr().map_err(failed)?.port();
    let drive = Drive::at(home.kept.borrow().drive.clone());
    let address = drive.address(port);
    Ok(Served {
        listener,
        port,
        drive,
        address,
    })
}

/// Answers until `stop` says so. Every change is written down before its
/// answer leaves.
///
/// # Errors
///
/// The disk. Without the network it goes on with what is on this device.
pub fn run(
    home: &mut Home,
    node: &dyn Node,
    (circle, served): (Option<&str>, &mut Served),
    stop: &dyn Fn() -> bool,
) -> Did<()> {
    while !stop() {
        home.online(node, |work| {
            let _ = work.round()?;
            let bench = work.bench;
            let mut apps = load(&bench)?;
            let circle = work.circle(circle)?;
            let (began, mut looked) = (Instant::now(), None::<Instant>);
            while began.elapsed() < ROUND && !stop() {
                let look = looked.is_none_or(|at| at.elapsed() >= LOOK);
                if look {
                    looked = Some(Instant::now());
                }
                carry(&bench, &mut apps, look)?;
                match served.listener.accept() {
                    Ok((stream, _)) => {
                        one(&bench, circle, &mut apps, (stream, served))?;
                    }
                    Err(_) => bench.ways.rest(REST),
                }
            }
            carry(&bench, &mut apps, true)
        })?;
    }
    Ok(())
}

fn one(
    bench: &Bench<'_, '_>,
    circle: &mut Circle,
    apps: &mut Apps,
    (stream, served): (std::net::TcpStream, &mut Served),
) -> Did<()> {
    if stream.set_nonblocking(false).is_err() {
        return Ok(());
    }
    let failed = Cell::new(None);
    // A program that hangs up is no trouble of the server.
    let _ = answer(stream, served.port, &mut |request| {
        let reads = matches!(
            request.method.as_str(),
            "GET" | "HEAD" | "PROPFIND" | "OPTIONS"
        );
        let said = kit(bench, |kit| {
            served.drive.answer(kit, circle, apps, &request)
        });
        if reads {
            return said;
        }
        let wrote = bench
            .rooms
            .save_circle(circle)
            .and_then(|()| bench.save().map_err(HomeError::from))
            .and_then(|()| {
                apps.all()
                    .try_for_each(|(app, _, space)| bench.rooms.save_space(app, space))
            });
        match wrote {
            Ok(()) => said,
            Err(e) => {
                failed.set(Some(e));
                bud_app::http::Answer::status(507)
            }
        }
    });
    failed.take().map_or(Ok(()), Err)
}

/// Where the codes go and come from: a viewer shows `code.png` of the one
/// directory on a screen, and a camera program saves what it sees into the
/// other.
#[derive(Debug, Clone)]
pub struct Rig {
    /// The directory the screen shows.
    pub screen: PathBuf,
    /// The directory the camera fills.
    pub camera: PathBuf,
    /// How long one code stands.
    pub stands: Duration,
    /// Given up after so long without a new code.
    pub patience: Duration,
}

struct Eye {
    seen: BTreeSet<PathBuf>,
    since: Instant,
}

impl Rig {
    fn show(&self, code: &[u8]) -> Did<()> {
        print_code(code, &self.screen.join("code.png"))
    }

    /// The codes of pictures that came since the last look. A picture that
    /// shows none is passed over: a camera takes many of those.
    fn look(&self, eye: &mut Eye) -> Did<Vec<Vec<u8>>> {
        let mut new = Vec::new();
        for file in std::fs::read_dir(&self.camera).map_err(disk(&self.camera))? {
            let path = file.map_err(disk(&self.camera))?.path();
            let picture = path.extension().is_some_and(|e| e == "png");
            if picture && !eye.seen.contains(&path) {
                new.push(path);
            }
        }
        new.sort();
        let mut codes = Vec::new();
        for path in new {
            if let Ok(code) = read_code(&path) {
                eye.since = Instant::now();
                codes.push(code);
            }
            eye.seen.insert(path);
        }
        if codes.is_empty() && eye.since.elapsed() > self.patience {
            return no("nothing was seen for too long");
        }
        Ok(codes)
    }

    fn eye(&self) -> Did<Eye> {
        for dir in [&self.screen, &self.camera] {
            std::fs::create_dir_all(dir).map_err(disk(dir))?;
        }
        Ok(Eye {
            seen: BTreeSet::new(),
            since: Instant::now(),
        })
    }
}

/// Sends a file from this screen to another device's camera. No network is
/// asked for anything; the files it leans on go along only when the other
/// device has not got them.
///
/// # Errors
///
/// A file too long for the air, or nobody watches.
pub fn send(
    work: &mut Work<'_, '_>,
    circle: Option<&str>,
    (name, symbol): (&str, u16),
    rig: &Rig,
) -> Did<()> {
    let bench = work.bench;
    let circle = work.circle(circle)?;
    let version = named(circle, name)?.version.clone();
    if version.len > LONGEST {
        return no("this file is too long to be shown code by code");
    }
    let near: Vec<Id> = {
        let files = circle.files();
        let mut near: Vec<(usize, Id)> = files
            .standing()
            .map(|r| &r.version)
            .filter(|v| v.version != version.version)
            .map(|v| {
                let shared = v.traces.iter().filter(|t| version.traces.contains(t));
                (shared.count(), v.version)
            })
            .filter(|(shared, _)| *shared > 0)
            .collect();
        near.sort_by_key(|(shared, _)| std::cmp::Reverse(*shared));
        near.truncate(LEANS);
        near.into_iter().map(|(_, id)| id).collect()
    };
    let (content, near) = kit(&bench, |kit| {
        let content = circle.read(kit, &version.version)?;
        let near: Vec<Vec<u8>> = near
            .iter()
            .filter_map(|id| circle.read(kit, id).ok())
            .collect();
        Ok::<_, HomeError>((content, near))
    })?;
    let film = |content: &[u8], near: &[Vec<u8>]| {
        Films
            .write(content, near)
            .ok_or_else(|| HomeError::Asked(format!("{name} does not go into a QR video")))
    };
    let alone = film(&content, &[])?;
    let leaning = if near.is_empty() {
        None
    } else {
        Films.write(&content, &near)
    };
    // Leaning pays only when it shortens the film.
    let (film_of, sources) = match leaning.filter(|f| f.len() < alone.len()) {
        Some(leaning) => {
            let sources: Vec<Source> = near
                .iter()
                .map(|c| {
                    Ok(Source {
                        digest: ContentId::public(c).digest,
                        film: film(c, &[])?,
                    })
                })
                .collect::<Did<_>>()?;
            (leaning, sources)
        }
        None => (alone, Vec::new()),
    };
    let digest = ContentId::public(&content).digest;
    let kind = (name, version.kind.as_str());
    let mut sender =
        Sender::new(rand::random(), kind, digest, film_of, sources, symbol).map_err(asked)?;
    let mut eye = rig.eye()?;
    while let Some(code) = sender.show().map_err(asked)? {
        rig.show(&code)?;
        bench.ways.rest(rig.stands);
        for code in rig.look(&mut eye)? {
            if sender.hear(&code).is_ok_and(|h| h == Heard::Done) {
                return Ok(());
            }
        }
    }
    Ok(())
}

/// Takes in the file another device shows, and puts it into the circle.
///
/// # Errors
///
/// Nothing is shown, or what came is not what was offered.
pub fn receive(work: &mut Work<'_, '_>, circle: Option<&str>, rig: &Rig) -> Did<String> {
    let bench = work.bench;
    let mut eye = rig.eye()?;
    let mut receiver: Option<Receiver> = None;
    loop {
        for code in rig.look(&mut eye)? {
            let Some(receiver) = &mut receiver else {
                let circle = work.circle(circle)?;
                let find = |digest: &[u8; 32]| {
                    let id = circle
                        .files()
                        .standing()
                        .find(|r| r.version.digest == *digest)
                        .map(|r| r.version.version)?;
                    kit(&bench, |kit| circle.read(kit, &id)).ok()
                };
                // Codes of something else are passed over.
                receiver = Receiver::new(&code, find).ok();
                continue;
            };
            let Ok(came) = receiver.see(&code, &Films) else {
                continue;
            };
            let Some(came) = came.cloned() else {
                continue;
            };
            rig.show(&receiver.show())?;
            for source in came.sources {
                let digest = ContentId::public(&source).digest;
                let name = format!(
                    "sources/{}",
                    hex::encode(digest.get(..8).unwrap_or(&digest))
                );
                let kind = "application/octet-stream";
                put_bytes(work, circle, (&name, kind, bench.tick.now), source)?;
            }
            let name = came.name.clone();
            put_bytes(
                work,
                circle,
                (&name, &came.kind, bench.tick.now),
                came.content,
            )?;
            return Ok(name);
        }
        if let Some(receiver) = &receiver {
            rig.show(&receiver.show())?;
        }
        bench.ways.rest(rig.stands);
    }
}
