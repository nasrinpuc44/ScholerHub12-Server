const express = require("express");
const { MongoClient, ObjectId } = require("mongodb");
const cors = require("cors");
const jwt = require("jsonwebtoken");
require("dotenv").config();
const stripe = require("stripe")(process.env.STRIPE_SECRET);

const app = express();
const port = process.env.PORT || 5000;


app.use(cors());
app.use(express.json());

// -------------------------------------------------------------------
// ## 2. MONGODB CONNECTION ##
// -------------------------------------------------------------------
const uri = process.env.MONGO_URI;
const client = new MongoClient(uri, {
  useNewUrlParser: true,
  useUnifiedTopology: true,
});

async function run() {
  try {
    // Connect the client to the server
    await client.connect();
    console.log("MongoDB Connected Successfully! 🚀");

    
    const database = client.db(process.env.DB_NAME);
    const usersCollection = database.collection("users");
    const scholarshipsCollection = database.collection("scholarships");
    const reviewsCollection = database.collection("reviews");
    const applicationsCollection = database.collection("applications");

    // -------------------------------------------------------------------
    // ## 3. MIDDLEWARE FOR AUTH & AUTHORIZATION ##
    // -------------------------------------------------------------------

    
    const verifyToken = (req, res, next) => {
      const authHeader = req.headers.authorization;
      console.log("authHeader", authHeader);
      if (!authHeader) {
        return res
          .status(401)
          .send({ message: "No token provided. Unauthorized access." });
      }
      const token = authHeader.split(" ")[1];
      jwt.verify(token, process.env.JWT_SECRET, (err, decoded) => {
        if (err) {
          return res.status(403).send({ message: "Invalid token. Forbidden." });
        }
        console.log(decoded);
        req.user = decoded; 

        next();
      });
    };

  
    const verifyAdmin = async (req, res, next) => {
      const user = await usersCollection.findOne({
        _id: new ObjectId(req.user.id),
      });
      if (user && user.role === "admin") {
        next();
      } else {
        return res
          .status(403)
          .send({ message: "Requires Admin role. Access denied." });
      }
    };

   
    const verifyAdminOrModerator = async (req, res, next) => {
      const user = await usersCollection.findOne({
        _id: new ObjectId(req.user.id),
      });
      if (user && (user.role === "admin" || user.role === "moderator")) {
        next();
      } else {
        return res.status(403).send({
          message: "Requires Admin or Moderator role. Access denied.",
        });
      }
    };

    // -------------------------------------------------------------------
    // ## 4. API ROUTES ##
    // -------------------------------------------------------------------

    app.get("/api", (req, res) => {
      res.send("Scholarship API Server is running... 🌐");
    });

    // ### USER API ###
    // ----------------

    
    app.post("/api/users/register", async (req, res) => {
      try {
        const { name, email } = req.body;

        const existingUser = await usersCollection.findOne({ email });
        if (existingUser) {
          return res
            .status(400)
            .json({ message: "User with this email already exists." });
        }
        const newUser = { name, email, role: "user", createdAt: new Date() };
        const result = await usersCollection.insertOne(newUser);
        res.status(201).json({
          message: "User registered successfully!",
          insertedId: result.insertedId,
        });
      } catch (error) {
        res.status(500).json({ message: "Server error", error: error.message });
      }
    });

   
    app.post("/api/users/login", async (req, res) => {
      try {
        const { email } = req.body;
        const user = await usersCollection.findOne({ email });
        if (!user) {
          return res.status(404).json({ message: "User not found." });
        }

        const token = jwt.sign(
          { id: user._id, role: user.role },
          process.env.JWT_SECRET,
          { expiresIn: "10h" }
        );
        res.json({
          message: "Login successful!",
          token,
          user: {
            id: user._id,
            name: user.name,
            email: user.email,
            role: user.role,
          },
        });
      } catch (error) {
        res.status(500).json({ message: "Server error", error: error.message });
      }
    });

   
    app.post("/api/Google-login", async (req, res) => {
      const { name, email, photoUrl } = req.body;
      try {
        const user = await usersCollection.findOne({ email });

        if (!user) {
          const Result = await usersCollection.insertOne({
            name,
            email,
            photoUrl,
          });

          const token = jwt.sign(
            { id: Result._id, role: Result.role },
            process.env.JWT_SECRET,
            { expiresIn: "1h" }
          );

          res.json({ message: "Login successful", token });
          return;
        }
        const token = jwt.sign(
          { id: user._id, role: user.role },
          process.env.JWT_SECRET,
          { expiresIn: "10h" }
        );
        res.json({ message: "Login successful", token });
      } catch (err) {
        res.status(500).json({ message: "Server error" });
      }
    });

    
    app.get("/api/users", verifyToken, verifyAdmin, async (req, res) => {
      try {
        const users = await usersCollection
          .find({}, { projection: { password: 0 } })
          .toArray();
        res.json(users);
      } catch (error) {
        res.status(500).json({ message: "Server error", error: error.message });
      }
    });

   
    app.get("/api/user", verifyToken, async (req, res) => {
      try {
        const user = await usersCollection.findOne(
          { _id: new ObjectId(req.user.id) },
          { projection: { password: 0 } }
        );
        if (!user) return res.status(404).json({ message: "User not found" });
        res.json(user);
      } catch (error) {
        res.status(500).json({ message: "Server error", error: error.message });
      }
    });

    
    app.patch(
      "/api/users/role/:id",
      verifyToken,
      verifyAdmin,
      async (req, res) => {
        try {
          const { role } = req.body;
          if (!["user", "moderator", "admin"].includes(role)) {
            return res.status(400).json({ message: "Invalid role specified." });
          }
          const result = await usersCollection.updateOne(
            { _id: new ObjectId(req.params.id) },
            { $set: { role } }
          );
          if (result.matchedCount === 0)
            return res.status(404).json({ message: "User not found" });
          res.json({ message: "User role updated successfully" });
        } catch (error) {
          res
            .status(500)
            .json({ message: "Server error", error: error.message });
        }
      }
    );

    app.patch("/api/updateuser/:id", verifyToken, async (req, res) => {
      try {
        const updateData = req.body;
        const result = await usersCollection.updateOne(
          { _id: new ObjectId(req.params.id) },
          { $set: { ...updateData } }
        );
        console.log(result);
        if (result.matchedCount === 0)
          return res.status(404).json({ message: "User not found" });
        res.json({ message: "User role updated successfully" });
      } catch (error) {
        res.status(500).json({ message: "Server error", error: error.message });
      }
    });

    // ### SCHOLARSHIP API ###
    // -----------------------

    // POST /api/scholarships - Add a new scholarship (Admin/Moderator only)
    app.post(
      "/api/scholarships",
      verifyToken,
      verifyAdminOrModerator,
      async (req, res) => {
        try {
          const scholarshipData = {
            ...req.body,
            postedByUser: new ObjectId(req.user.id),
            postDate: new Date(),
          };
          // Ensure numeric types are correct
          scholarshipData.serviceCharge = Number(scholarshipData.serviceCharge);
          scholarshipData.applicationDeadline = new Date(
            scholarshipData.applicationDeadline
          );

          const result = await scholarshipsCollection.insertOne(
            scholarshipData
          );
          res.status(201).json({
            message: "Scholarship added successfully!",
            insertedId: result.insertedId,
          });
        } catch (error) {
          res
            .status(500)
            .json({ message: "Server error", error: error.message });
        }
      }
    );

    // GET /api/scholarships - Get all scholarships
    app.get("/api/scholarships", async (req, res) => {
      try {
        const scholarships = await scholarshipsCollection.find().toArray();
        res.json(scholarships);
      } catch (error) {
        res.status(500).json({ message: "Server error", error: error.message });
      }
    });

    // GET /api/scholarships/:id - Get a single scholarship
    app.get("/api/scholarships/:id", async (req, res) => {
      try {
        const scholarship = await scholarshipsCollection.findOne({
          _id: new ObjectId(req.params.id),
        });
        if (!scholarship)
          return res.status(404).json({ message: "Scholarship not found" });
        res.json(scholarship);
      } catch (error) {
        res.status(500).json({ message: "Server error", error: error.message });
      }
    });

    // PATCH /api/scholarships/:id - Update a scholarship (Admin/Moderator only)
    app.patch(
      "/api/scholarships/:id",
      verifyToken,
      verifyAdminOrModerator,
      async (req, res) => {
        try {
          const updateData = req.body;
          // Ensure types are correct if they are being updated
          if (updateData.serviceCharge)
            updateData.serviceCharge = Number(updateData.serviceCharge);
          if (updateData.applicationDeadline)
            updateData.applicationDeadline = new Date(
              updateData.applicationDeadline
            );

          const result = await scholarshipsCollection.updateOne(
            { _id: new ObjectId(req.params.id) },
            { $set: updateData }
          );
          if (result.matchedCount === 0)
            return res.status(404).json({ message: "Scholarship not found" });
          res.json({ message: "Scholarship updated successfully!" });
        } catch (error) {
          res
            .status(500)
            .json({ message: "Server error", error: error.message });
        }
      }
    );

    // DELETE /api/scholarships/:id - Delete a scholarship (Admin/Moderator only)
    app.delete(
      "/api/scholarships/:id",
      verifyToken,
      verifyAdminOrModerator,
      async (req, res) => {
        try {
          const scholarshipId = new ObjectId(req.params.id);
          const deleteResult = await scholarshipsCollection.deleteOne({
            _id: scholarshipId,
          });
          if (deleteResult.deletedCount === 0)
            return res.status(404).json({ message: "Scholarship not found" });

          await reviewsCollection.deleteMany({ scholarshipId: scholarshipId });
          await applicationsCollection.deleteMany({
            scholarshipId: scholarshipId,
          });

          res.json({
            message: "Scholarship and related data deleted successfully!",
          });
        } catch (error) {
          res
            .status(500)
            .json({ message: "Server error", error: error.message });
        }
      }
    );

    // ### REVIEW API ###
    // ------------------

    // POST /api/reviews - Add a review
    app.post("/api/reviews", verifyToken, async (req, res) => {
      try {
        console.log(req.body)
        const reviewData = {
          ...req.body,
          scholarshipId: new ObjectId(req.body.scholarshipId),
          reviewer: new ObjectId(req.user.id),
          rating: Number(req.body.rating),
          createdAt: new Date(),
        };
        const result = await reviewsCollection.insertOne(reviewData);
        res.status(201).json({
          message: "Review added successfully!",
          insertedId: result.insertedId,
        });
      } catch (error) {
        res.status(500).json({ message: "Server error", error: error.message });
      }
    });
    app.get("/api/reviews", verifyToken, async (req, res) => {
      try {
        const result = await reviewsCollection.find().toArray();
        res.json(result);
      } catch (error) {
        res.status(500).json({ message: "Server error", error: error.message });
      }
    });

    // GET /api/reviews/scholarship/:scholarshipId - Get all reviews for a scholarship
    app.get("/api/reviews/scholarship/:scholarshipId", async (req, res) => {
      try {
        const pipeline = [
          { $match: { scholarshipId: new ObjectId(req.params.scholarshipId) } },
          {
            $lookup: {
              from: "users",
              localField: "reviewer",
              foreignField: "_id",
              as: "reviewerInfo",
            },
          },  
        ];
        const reviews = await reviewsCollection.aggregate(pipeline).toArray();
        
        res.json(reviews);
      } catch (error) {
        res.status(500).json({ message: "Server error", error: error.message });
      }
    });

    // get user review
    app.get("/api/reviews/user/:userId", async (req, res) => {
      try {
        const reviews = await reviewsCollection
          .find({ reviewer: new ObjectId(req.params.userId) })
          .toArray();
        res.json(reviews);
      } catch (error) {
        res.status(500).json({ message: "Server error", error: error.message });
      }
    });

    // GET /api/reviews/:id - Get a single review
    app.get("/api/reviews/:id", async (req, res) => {
      try {
        const review = await reviewsCollection.findOne({
          _id: new ObjectId(req.params.id),
        });
        if (!review)
          return res.status(404).json({ message: "Review not found" });
        res.json(review);
      } catch (error) {
        res.status(500).json({ message: "Server error", error: error.message });
      }
    });

    // PATCH /api/reviews/:id - Update a review (Only owner)
    app.patch("/api/reviews/:id", verifyToken, async (req, res) => {
      try {
        const review = await reviewsCollection.findOne({
          _id: new ObjectId(req.params.id),
        });
        if (!review)
          return res.status(404).json({ message: "Review not found." });
        if (review.reviewer.toString() !== req.user.id) {
          return res
            .status(403)
            .json({ message: "You can only update your own reviews." });
        }
        const updateData = req.body;
        if (updateData.rating) updateData.rating = Number(updateData.rating);
        const result = await reviewsCollection.updateOne(
          { _id: new ObjectId(req.params.id) },
          { $set: updateData }
        );
        res.json({ message: "Review updated successfully" });
      } catch (error) {
        res.status(500).json({ message: "Server error", error: error.message });
      }
    });

    // DELETE /api/reviews/:id - Delete a review (Owner or Admin/Moderator)
    app.delete("/api/reviews/:id", verifyToken, async (req, res) => {
      try {
        const review = await reviewsCollection.findOne({
          _id: new ObjectId(req.params.id),
        });
        if (!review)
          return res.status(404).json({ message: "Review not found." });

        const user = await usersCollection.findOne({
          _id: new ObjectId(req.user.id),
        });
        const isOwner = review.reviewer.toString() === req.user.id;
        const isAdminOrMod = user.role === "admin" || user.role === "moderator";

        if (!isOwner && !isAdminOrMod) {
          return res
            .status(403)
            .json({ message: "Access denied. You cannot delete this review." });
        }
        await reviewsCollection.deleteOne({ _id: new ObjectId(req.params.id) });
        res.json({ message: "Review deleted successfully." });
      } catch (error) {
        res.status(500).json({ message: "Server error", error: error.message });
      }
    });

    // ### APPLY SCHOLARSHIP API ###
    // -----------------------------

    // POST /api/applications - Add an application
    app.post("/api/applications", verifyToken, async (req, res) => {
      try {
        const applicationData = {
          ...req.body,
          applicantId: new ObjectId(req.user.id),
          scholarshipId: new ObjectId(req.body.scholarshipId),
          applicationDate: new Date(),
          status: "pending",
        };
        const result = await applicationsCollection.insertOne(applicationData);
        res.status(201).json({
          message: "Application submitted successfully!",
          insertedId: result.insertedId,
        });
      } catch (error) {
        res.status(500).json({ message: "Server error", error: error.message });
      }
    });

    // GET /api/applications - Get all applications (Admin/Moderator only)
    app.get(
      "/api/applications",
      verifyToken,
      verifyAdminOrModerator,
      async (req, res) => {
        try {
          // This is an example of joining collections using aggregation
          const pipeline = [
            {
              $lookup: {
                from: "users",
                localField: "applicantId",
                foreignField: "_id",
                as: "applicantInfo",
              },
            },
            {
              $lookup: {
                from: "scholarships",
                localField: "scholarshipId",
                foreignField: "_id",
                as: "scholarshipInfo",
              },
            },
          ];
          const applications = await applicationsCollection
            .aggregate(pipeline)
            .toArray();
          console.log(applications);
          res.json(applications);
        } catch (error) {
          console.log(error);
          res
            .status(500)
            .json({ message: "Server error", error: error.message });
        }
      }
    );

    // GET /api/applications/user/:userId - Get applications for a specific user
    app.get("/api/applications/user/:userId", verifyToken, async (req, res) => {
      try {
        if (req.user.id !== req.params.userId && req.user.role !== "admin") {
          return res.status(403).json({ message: "Access denied." });
        }
        const applications = await applicationsCollection
          .find({ applicantId: new ObjectId(req.params.userId) })
          .toArray();

        res.json(applications);
      } catch (error) {
        res.status(500).json({ message: "Server error", error: error.message });
      }
    });

    // GET /api/applications/:id - Get a single application
    app.get("/api/applications/:id", verifyToken, async (req, res) => {
      try {
        const application = await applicationsCollection.findOne({
          _id: new ObjectId(req.params.id),
        });
        if (!application)
          return res.status(404).json({ message: "Application not found" });
        res.json(application);
      } catch (error) {
        res.status(500).json({ message: "Server error", error: error.message });
      }
    });

    // PATCH /api/applications/:id - Update an application status (Admin/Moderator only)
    app.patch(
      "/api/applications/:id",
      verifyToken,
      verifyAdminOrModerator,
      async (req, res) => {
        try {
          const { status, feedback } = req.body;
          const result = await applicationsCollection.updateOne(
            { _id: new ObjectId(req.params.id) },
            { $set: { status, feedback } }
          );
          if (result.matchedCount === 0)
            return res.status(404).json({ message: "Application not found" });
          res.json({ message: "Application updated successfully!" });
        } catch (error) {
          res
            .status(500)
            .json({ message: "Server error", error: error.message });
        }
      }
    );

    // update user application
    app.patch("/api/user/applications/:id", verifyToken, async (req, res) => {
      try {
        const updateData = req.body;
        const result = await applicationsCollection.updateOne(
          { _id: new ObjectId(req.params.id) },
          { $set: updateData }
        );
        if (result.matchedCount === 0)
          return res.status(404).json({ message: "Application not found" });
        res.json({ message: "Application updated successfully!" });
      } catch (error) {
        res.status(500).json({ message: "Server error", error: error.message });
      }
    });

    // DELETE /api/applications/:id - Delete an application (by user or admin)
    app.delete("/api/applications/:id", verifyToken, async (req, res) => {
      try {
        const application = await applicationsCollection.findOne({
          _id: new ObjectId(req.params.id),
        });
        if (!application)
          return res.status(404).json({ message: "Application not found" });

        const user = await usersCollection.findOne({
          _id: new ObjectId(req.user.id),
        });
        if (
          application.applicantId.toString() !== req.user.id &&
          user.role === "user"
        ) {
          return res.status(403).json({ message: "Access denied." });
        }

        await applicationsCollection.deleteOne({
          _id: new ObjectId(req.params.id),
        });
        res.json({ message: "Application deleted successfully!" });
      } catch (error) {
        res.status(500).json({ message: "Server error", error: error.message });
      }
    });

    // create payment intent
    app.post("/api/create-payment-intent", async (req, res) => {
      const { price } = req.body;
      console.log(price);
      const totalamount = price * 100;
      console.log(price, totalamount);
      // Create a PaymentIntent with the order amount and currency
      const paymentIntent = await stripe.paymentIntents.create({
        amount: totalamount,
        currency: "usd",
        // automatic_payment_methods: ['card'],
      });

      res.send({
        clientSecret: paymentIntent.client_secret,
      });
    });

    // -------------------------------------------------------------------
    // ## 5. START SERVER ##
    // -------------------------------------------------------------------
    app.listen(port, () => {
      console.log(`✅ Server is running on http://localhost:${port}`);
    });
  } finally {
    // Ensures that the client will close when you finish/error
    // await client.close(); // You might not want to close it if the server should stay running
  }
}
run().catch(console.dir);
