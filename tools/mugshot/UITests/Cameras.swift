import XCTest

final class Cameras: XCTestCase {
  func testNewPhotoBundle() throws {
    continueAfterFailure = false
    let app = XCUIApplication()
    app.launch()
    let scans = app.buttons["Scans"]
    if scans.waitForExistence(timeout: 4) { scans.tap() }
    XCTAssertTrue(app.buttons["Remote monitor"].waitForExistence(timeout: 8))
    let newBundle = app.buttons["New photo bundle"]
    XCTAssertTrue(newBundle.waitForExistence(timeout: 8))
    newBundle.tap()
    let ready = app.staticTexts["Frame your face, then start"]
    XCTAssertTrue(ready.waitForExistence(timeout: 15))
    XCTAssertTrue(app.staticTexts["0 / 9 photos"].exists)
    app.buttons["Eye detail"].tap()
    XCTAssertTrue(app.staticTexts["0 / 4 photos"].waitForExistence(timeout: 5))
    XCTAssertTrue(ready.waitForExistence(timeout: 12))
    let lens = app.staticTexts.matching(NSPredicate(format: "label CONTAINS 'Start around'"))
      .firstMatch
    XCTAssertTrue(app.buttons["Link monitor"].isEnabled)
    if lens.label.contains("Telephoto") {
      XCTAssertTrue(app.buttons["Telephoto"].isSelected)
      app.buttons["2× Wide"].tap()
      XCTAssertTrue(ready.waitForExistence(timeout: 12))
      XCTAssertTrue(lens.label.contains("2× wide"))
      app.buttons["Telephoto"].tap()
      XCTAssertTrue(ready.waitForExistence(timeout: 12))
      XCTAssertTrue(lens.label.contains("Telephoto"))
    }
    print("PHOTO LENS", lens.label)
    app.buttons["Close"].tap()
    XCTAssertTrue(newBundle.waitForExistence(timeout: 5))
  }
  func testCompanionLibrary() throws {
    let app = XCUIApplication()
    app.launch()
    XCTAssertTrue(app.navigationBars["Saved scans"].waitForExistence(timeout: 10))
    XCTAssertTrue(app.buttons["Import ZIP"].exists)
    XCTAssertTrue(app.buttons["New photo bundle"].isHittable)
    XCTAssertTrue(app.buttons["Remote monitor"].isHittable)
    if !app.buttons["Import ZIP"].exists {
      print("Library controls", app.buttons.allElementsBoundByIndex.map { $0.identifier })
    }
  }
  func testModeSwitchAndReview() throws {
    continueAfterFailure = false
    let app = XCUIApplication()
    app.launch()
    func waitForClearHeader() {
      let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")
      let banner = springboard.descendants(matching: .any)["NotificationShortLookView"].firstMatch
      let clear = expectation(for: NSPredicate(format: "exists == false"), evaluatedWith: banner)
      wait(for: [clear], timeout: 15)
    }
    func awaitPreview() {
      let size = app.staticTexts.matching(NSPredicate(format: "label CONTAINS 'RGB ·'")).firstMatch
      XCTAssertTrue(size.waitForExistence(timeout: 18))
      XCTAssertTrue(app.buttons["Start scan"].isEnabled)
    }
    awaitPreview()
    waitForClearHeader()
    app.buttons["Expressions"].tap()
    XCTAssertTrue(app.staticTexts["1:23"].waitForExistence(timeout: 4))
    app.buttons["Raw"].tap()
    XCTAssertTrue(app.buttons["Options"].waitForExistence(timeout: 3))
    awaitPreview()
    waitForClearHeader()
    app.buttons["Tracked"].tap()
    XCTAssertTrue(app.switches["Speak cues"].waitForExistence(timeout: 3))
    awaitPreview()
    waitForClearHeader()
    app.buttons["Scans"].tap()
    if !app.navigationBars["Saved scans"].waitForExistence(timeout: 4) {
      waitForClearHeader()
      app.buttons["Scans"].tap()
    }
    XCTAssertTrue(app.navigationBars["Saved scans"].waitForExistence(timeout: 5))
    let scans = app.buttons.matching(identifier: "savedScan").firstMatch
    if app.staticTexts["No scans yet"].exists {
      throw XCTSkip("Save a Mugshot scan to exercise preview")
    }
    XCTAssertTrue(scans.waitForExistence(timeout: 8))
    scans.swipeLeft()
    let delete = app.buttons["Delete"].firstMatch
    XCTAssertTrue(delete.waitForExistence(timeout: 3))
    delete.tap()
    XCTAssertTrue(app.alerts.buttons["Cancel"].waitForExistence(timeout: 4))
    app.alerts.buttons["Cancel"].tap()
    scans.tap()
    let depth = app.buttons["3D depth"]
    XCTAssertTrue(depth.waitForExistence(timeout: 8))
    func play() {
      let play = app.buttons["Play"].firstMatch
      XCTAssertTrue(play.waitForExistence(timeout: 5))
      let before = app.staticTexts["frameCounter"].label
      play.tap()
      let pause = app.buttons["Pause"].firstMatch
      XCTAssertTrue(pause.waitForExistence(timeout: 4))
      pause.tap()
      XCTAssertNotEqual(app.staticTexts["frameCounter"].label, before)
      XCTAssertTrue(play.waitForExistence(timeout: 4))
    }
    play()
    depth.tap()
    XCTAssertTrue(
      app.staticTexts.matching(
        NSPredicate(
          format: "label BEGINSWITH '3D ·'"
        )
      ).firstMatch.waitForExistence(timeout: 6))
    play()
    app.buttons["Smooth"].tap()
    XCTAssertTrue(
      app.staticTexts.matching(NSPredicate(format: "label BEGINSWITH '3D · Smooth'")).firstMatch
        .waitForExistence(timeout: 6))
    app.buttons["Original"].tap()
    app.buttons["Add rear photos"].tap()
    XCTAssertTrue(app.staticTexts["Frame your face, then start"].waitForExistence(timeout: 10))
    app.buttons["Eye detail"].tap()
    XCTAssertTrue(app.staticTexts["0 / 4 photos"].waitForExistence(timeout: 5))
    let lens = app.staticTexts.matching(NSPredicate(format: "label CONTAINS 'Start around'"))
      .firstMatch
    XCTAssertTrue(lens.waitForExistence(timeout: 5))
    let ready = app.staticTexts["Frame your face, then start"]
    XCTAssertTrue(ready.waitForExistence(timeout: 12))
    print("EYE LENS", lens.label)
    app.buttons["Mouth"].tap()
    XCTAssertTrue(ready.waitForExistence(timeout: 12))
    XCTAssertTrue(app.staticTexts["0 / 3 photos"].exists)
    app.buttons["Head"].tap()
    XCTAssertTrue(ready.waitForExistence(timeout: 12))
    app.buttons["Close"].tap()
  }
}
